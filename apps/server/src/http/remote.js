// Read-only diagnostics use approved telemetry snapshots. Isolated sessions use terminal.js.
paths.remote = "M3 4h18v16H3z M7 9l3 3-3 3 M13 15h4";
labels.remote_session = "远程运维授权";
Object.assign(messages, {
  remote_not_ready:
    "请核对在线状态、采样新鲜度、部署编号和服务授权。现场确认前需等待停止状态及异常探针上报。",
  remote_busy: "已有未过期的会话或停服申请。请返回设备查看进度。",
  stop_unconfirmed: "尚无本次授权后新触发的服务告警，或已经确认过。请刷新后核对。",
});
const remoteAccess = (d) => d && (!!accessData || !!nomination(d) || historyAllowed(d) || can("operator", d) || can("auditor", d) || orgRole("approver"));
const remoteScope = (a) =>
  a.parameters.purpose === "workbench" ? planLabel(a.parameters) :
  a.parameters.purpose === "field_stop"
    ? "只读诊断与现场停服确认 · " + a.parameters.probe + " → " + a.parameters.service
    : "只读诊断";
const remoteSessions = (d) =>
  approvals.filter((a) => a.action === "remote_session" && a.targets[0].device_id === d.device_id);
const remoteOwn = (a) => a.applicant === me.user_id && ["pending", "approved"].includes(a.state) && Date.parse(a.redeem_by) > workTime();
const remoteReady = (d) =>
  !!d &&
  can("operator", d) &&
  d.state === "enabled" &&
  d.link === "online" &&
  d.freshness === "fresh" &&
  !d.degraded &&
  !!d.deployment_id;
const remoteShortcut = (d) =>
  d.state !== "pending" && remoteAccess(d) && button("远程运维", () => remoteDesk(d));
const remotePath = (a) => "/remote-sessions/" + encodeURIComponent(a.approval_id) + "/events";
const remoteKinds = {
  overview: "设备概况",
  metrics: "性能指标",
  services: "探针状态",
  confirm_stop: "现场停服确认",
  export: "报告导出",
};
function remoteRows(add, matches) {
  for (const d of devices) {
    if (!remoteAccess(d) && !can("monitoring_admin", d)) continue;
    const r = readiness(d),
      sessions = remoteSessions(d),
      current = sessions.find(remoteOwn);
    if (
      !matches(
        d.asset_code,
        d.name,
        d.device_id,
        ...sessions.flatMap((a) => [a.ticket, a.applicant, a.approval_id]),
        ...Object.values(r?.native || {}).map((v) => v.service),
      )
    )
      continue;
    add(
      pair(d.name, d.asset_code),
      pair(labels[d.link], "Agent " + (d.agent_version || "—")),
      pair(Object.keys(r?.native || {}).length + " 个本机服务", availablePlans(r).length + " 项可用方案"),
      pair(current ? approvalState(current) : "无进行中会话", sessions.length + " 条申请记录"),
      row(
        guideLink(d),
        remoteReady(d) && !current && button("新建计划", () => requestPlan(d)),
        button("运维详情", () => remoteDesk(d)),
        !inspectOnly(d) && button("服务启停", () => remoteServices(d)),
        current &&
          (current.state === "approved"
            ? button("进入会话", () => openRemote(current))
            : approvalButton(current)),
      ),
    );
  }
  return ["设备 / 资产编号", "连接状态", "本地授权", "我的会话 / 全部记录", "操作"];
}
function remoteDesk(d) {
  const records = remoteSessions(d),
    current = records.find(remoteOwn);
  const contents = [
    facts([
      ["资产编号", d.asset_code],
      ["连接与采样", labels[d.link] + " · " + labels[d.freshness]],
      ["最近心跳", time(d.heartbeat_at)],
      ["业务健康", labels[d.health]],
    ]),
    inspectOnly(d)?node("p","guide",inspectionHint(d)):node(
      "p",
      "guide",
      "新建计划可预约维护、限定诊断范围和交付文档。快捷诊断会话从提交起 15 分钟内有效。服务恢复仍需独立审批。",
    ),
    row(runnable(d)&&devicePatrol(d),guideLink(d), remoteReady(d) && !current && button("新建计划", () => requestPlan(d))),
    !inspectOnly(d) && operationEntries(d,current),
    node("strong", "sectionLabel", "审批授权与会话记录"),
  ];
  if (!records.length)
    contents.push(node("p", "muted", "暂无会话。提交申请后可在这里跟踪审批、进入已授权会话并查看回放。"));
  for (const a of records) {
    contents.push(
      pair(
        a.ticket + " · " + approvalState(a),
        a.applicant + " · " + remoteScope(a) + " · 截止 " + time(a.redeem_by),
      ),
      row(
        button(ownReview(a) ? "审批" : "审批详情", () => review(a)),
        a.parameters.purpose==="workbench" && button("工作台",()=>openRemote(a,"plan")),
        remoteAccess(d) && !a.parameters.inspection_level && button("报告文件", () => openRemote(a, "files")),
        remoteAccess(d) && button("审计回放", () => openRemote(a, "audit")),
      ),
    );
  }
  if (!current && !remoteReady(d) && !inspectOnly(d))
    contents.push(node("p", "muted", "申请需要值班运维权限，设备已启用、在线，且采样新鲜、未降级。"));
  contents.push(
    sheetActions(
      refreshRecord("刷新", () => remoteDesk(device(d.device_id))),
      !inspectOnly(d) && button("主机权限",()=>hostPermissions(d)),
      !inspectOnly(d) && button("服务启停", () => remoteServices(d)),
      current
        ? button(
            current.state === "approved" ? "进入会话" : "查看申请",
            () => (current.state === "approved" ? openRemote(current) : review(current)),
            "primary",
          )
        : remoteReady(d) && button("申请诊断会话", () => requestRemote(d), "primary"),
    ),
  );
  sheet("远程运维 · " + d.name, contents, [], "remote");
}
function requestRemote(d, probe) {
  const service = probe && readiness(d).native[probe].service;
  const parameters = probe ? { purpose: "field_stop", probe, service } : { purpose: "diagnose" };
  sheet(
    probe ? "申请现场停服" : "申请诊断会话",
    [
      facts([
        ["设备", d.name + " · " + d.asset_code],
        ["范围", remoteScope({ parameters })],
        ["有效期", "提交起 15 分钟，逾期重新申请"],
      ]),
      node(
        "p",
        "guide",
        probe
          ? "审批通过后，由现场人员核实范围再停服。平台不下发停止指令。等待新告警后在会话内确认，再接手工单并单独申请恢复。"
          : "批准后可查看设备概况、性能和探针采样，所有诊断都将记入会话。",
      ),
      ticket(),
      reason(),
      sheetActions(button("返回设备", () => remoteDesk(d))),
    ],
    [["提交授权申请", (f, key) => apply("remote_session", d, parameters, f, key)]],
    "remote",
  );
}
function endRemote(a) {
  return button(
    "结束授权",
    () =>
      sheet(
        "结束授权",
        [
          pair(a.ticket, remoteScope(a)),
          node("p", "guide", guidedInspection(a) ? "仅结束本次授权并保留巡检资格。结束后可回放审批与巡检快照。" : a.parameters.host_access ? "停止新连接和续租。网关必须在当前租约到期前断开，请在在线会话核对断开与归档回执。" : a.parameters.host ? "仅结束平台授权。请在独立网关撤销访问并核对会话结束记录。" : isolatedPlan(a.parameters) ? "停止终端交互并销毁本次隔离环境。归档后可在审计回放中查看录像。" : "立即停止新增诊断和现场确认，已有报告仍可查询。关联工单需单独跟进。"),
          reason(),
          sheetActions(button("返回会话", () => openRemote(a))),
        ],
        [
          [
            "确认结束",
            async (f, key) => {
              const ended = await api("/approvals/" + a.approval_id + "/revoke", f, { key });
              if (guidedInspection(a) && station?.id === a.approval_id) {
                const s = station;
                s.joined = false;
                return () => stationSync(s);
              }
              if (station?.id === a.approval_id) {
                station.joined = false;
                await stationSync(station);
              }
              return trackedRequest(ended);
            },
            "danger",
          ],
        ],
        "remote",
      ),
    "link danger",
  );
}
function remoteServices(d) {
  const r = readiness(d),
    current = remoteSessions(d).find(remoteOwn);
  const contents = [
    node(
      "p",
      "guide",
      "启动和重启仅用于服务异常的工单。接手后选择本机已授权的方案，经独立审批由 Agent 执行一次。停服由现场人员执行。",
    ),
  ];
  const bindings = serviceBindings(r);
  if (!bindings.length)
    contents.push(node("p", "muted", "设备未上报可管理的本机服务。单独配置健康探针只允许监控。"));
  Object.entries(r?.native || {}).forEach(([probe, v], i) => {
    const plans = availablePlans(r).filter((p) => p.probe === probe && p.service === v.service);
    const canStop =
      remoteReady(d) &&
      v.state === "running" &&
      v.has_probe &&
      !v.blocked &&
      plans.some((p) => ["service_start", "service_recover"].includes(p.action)) &&
      d.services?.some((s) => s.target === probe && s.health === "healthy");
    contents.push(
      bindings[i],
      pair(
        "已启用方案",
        plans.map((p) => p.name + " · " + repairActions[p.action]).join("、") || "暂无可用方案",
      ),
    );
    if (canStop && !current)
      contents.push(row(button("申请现场停服", () => requestRemote(d, probe), "danger")));
    else if (can("operator", d) && !current)
      contents.push(node("small", "muted", "停服申请需要运行正常的独立探针、启动授权和可用启动方案。"));
  });
  contents.push(...serviceQueue(d));
  if (current)
    contents.push(
      row(
        button(current.state === "approved" ? "进入会话" : "待审批申请", () =>
          current.state === "approved" ? openRemote(current, "service") : review(current),
        ),
      ),
    );
  contents.push(
    sheetActions(
      button("服务授权", () => serviceAccess(d)),
      refreshRecord("刷新状态", () => remoteServices(device(d.device_id))),
      r && button("处置方案", () => repairList(d), "primary"),
    ),
  );
  sheet("服务启停 · " + d.name, contents, [], "remote");
}
function remoteIncident(a) {
  const c = incidentFor(a.alert_id);
  return row(
    c && button("查看工单", () => caseDetail(c), "primary"),
    !c && notTaken(a) && can("operator", device(a.device_id)) && button("接手建单", () => ack(a), "primary"),
    button("告警时间线", () => timeline(a)),
  );
}
const remoteActions = {
  request_approval: "申请会话",
  review: "审批决定",
  revoke_approval: "撤回或结束授权",
  open: "接手建单",
  request: "提交处置",
  approve: "批准处置",
  deny: "拒绝处置",
  revoke: "撤回处置",
  agent_queued: "等待 Agent 领取",
  agent_issued: "签发许可",
  agent_observing: "设备回执",
  agent_passed: "恢复验收通过",
  agent_failed: "处置未通过",
  close: "恢复结单",
};
const remoteTitle = (e) => remoteKinds[e.details.kind] || remoteActions[e.action] || e.action;
function remoteOutput(e) {
  const v = e.details.result,
    kind = e.details.kind;
  const line = (name, value) => name + "   " + (value ?? "—");
  if (kind==="join" && v?.mfa==="totp") return "申请人动态码验证通过 · 只读巡检 · 截止 "+time(v.deadline);
  if (kind==="mfa_denied") return "身份验证未通过，未授予本次访问。";
  if (kind==="playback") return "查看已留存的操作记录。";
  if (kind==="inspection_closed") return "巡检已撤权，不能重新进入、续期或读取新快照。历史记录按查看权限保留。";
  if (kind==="inspect") return [
    line("Agent", v.agent), line("快照", v.snapshot), line("心跳", time(v.heartbeat)),
    ...(v.tracked_alerts||[]).map(id=>line("关联告警",id)),
    ...v.services.map(x => line(x.target,probeSummary(x) + " · " + time(x.checked_at))),
    ...(v.outbox ? [line("待补报窗口 / 事件 / 累计丢弃", [v.outbox.windows,v.outbox.events,v.outbox.dropped].join(" / "))] : []),
  ].join("\n");
  if (kind==="begin" || kind==="accept") return [line("验收探针",v.probe.target),line("健康状态",labels[v.probe.health]),line("探测时间",time(v.probe.checked_at)),line("快照",v.snapshot)].join("\n");
  if (e.action==="work_event") return JSON.stringify(v,null,2);
  if (kind === "overview")
    return [
      line("资产", v.asset),
      line("平台", labels[v.platform] || v.platform),
      line("Agent", v.agent),
      line("心跳", time(v.heartbeat)),
      line("连接", labels[v.link]),
      line("监控", labels[v.freshness]),
      line("业务", labels[v.health]),
    ].join("\n");
  if (kind === "metrics")
    return (
      v.metrics
        .map((x) =>
          [
            labels[x.metric] + "   " + Number(x.last).toFixed(1) + "%",
            "均值 " + Number(x.mean).toFixed(1) + "% · " + x.count + " 次采样",
            time(x.start) + " 起 " + x.seconds + " 秒",
          ].join("  "),
        )
        .join("\n") || "当前配置最近 3 分钟无可信实时窗口"
    );
  if (kind === "services")
    return (
      v.services.map((x) => [x.target, labels[x.health], time(x.checked_at)].join("   ")).join("\n") ||
      "暂无探针采样"
    );
  if (kind === "confirm_stop")
    return [
      v.unit.service,
      unitStates[v.unit.state],
      v.probe.target + " · " + labels[v.probe.health],
      "告警 " + v.alert_id,
    ].join("\n");
  if (kind === "export") return "导出会话报告";
  return JSON.stringify(e.details, null, 2);
}
const remoteText = (e) => time(e.at) + " · " + e.actor + " · " + remoteTitle(e) + "\n" + remoteOutput(e);
function remotePlayback(events) {
  const display = node("pre", "remoteConsole"),
    slider = node("input", "remoteProgress"),
    title = node("strong");
  if (!events.length) return [node("p", "guide", "没有可回放的事件。")];
  let i = 0,
    timer;
  slider.type = "range";
  slider.min = 0;
  slider.max = events.length - 1;
  slider.setAttribute("aria-label", "选择事件");
  function seek(idx) {
    i = Math.max(0, Math.min(events.length - 1, idx));
    slider.value = i;
    title.textContent = "事件 " + (i + 1) + " / " + events.length + " · " + remoteTitle(events[i]);
    display.textContent = remoteText(events[i]);
    if (i === events.length - 1) stop();
  }
  function stop() {
    clearInterval(timer);
    timer = null;
    play.textContent = "播放";
  }
  const play = button(
    "播放",
    () => {
      if (timer) return stop();
      if (i === events.length - 1) seek(0);
      play.textContent = "暂停";
      timer = setInterval(() => {
        if (!display.isConnected || (!display.closest("#station") && !$("sheet").open)) return stop();
        seek(i + 1);
      }, 1800);
    },
    "primary",
  );
  slider.oninput = () => {
    stop();
    seek(Number(slider.value));
  };
  seek(0);
  const log = events.map((e, n) => {
    const b = button(n + 1 + " · " + remoteTitle(e), () => {
      stop();
      seek(n);
      title.scrollIntoView({ block: "nearest" });
    });
    const item = node("div", "remoteRecord");
    item.append(b, node("small", "", time(e.at) + " · " + e.actor));
    return item;
  });
  return [
    title,
    display,
    slider,
    row(
      button("上一步", () => {
        stop();
        seek(i - 1);
      }),
      play,
      button("下一步", () => {
        stop();
        seek(i + 1);
      }),
    ),
    ...log,
  ];
}
function remoteFiles(data) {
  const a = data.session;
  const formats = [
    ["json", "结构化审计记录", (x) => JSON.stringify(x, null, 2)],
    [
      "txt",
      "事件与诊断输出",
      (x) => [x.session.ticket, remoteScope(x.session), ...x.events.map(remoteText)].join("\n\n"),
    ],
  ];
  const parts = [node("p", "guide", "报告由已记录的会话事件生成。下载会产生导出记录。")];
  for (const [ext, label, format] of formats) {
    const name = "session-" + a.approval_id + "." + ext;
    const preview = node("pre", "remoteConsole", format(data));
    preview.hidden = true;
    parts.push(
      pair(label, name),
      row(
        button("预览 " + ext.toUpperCase(), () => {
          preview.hidden = !preview.hidden;
        }),
        button("下载 " + ext.toUpperCase(), async () => {
          const token = csrf,
            fresh = await api(remotePath(a), { kind: "export" });
          if (!me || token !== csrf) return;
          const url = URL.createObjectURL(
            new Blob([format(fresh)], {
              type: ext === "json" ? "application/json" : "text/plain;charset=utf-8",
            }),
          );
          const link = node("a");
          link.href = url;
          link.download = name;
          link.click();
          setTimeout(() => URL.revokeObjectURL(url), 30000);
        }),
      ),
      preview,
    );
  }
  return parts;
}
async function openRemote(a, tab = "terminal", data = null) {
  if (a.parameters.purpose==="workbench") return launchStation(a,tab==="terminal"?"plan":tab);
  const session = csrf,
    form = $("edit").onsubmit,
    wasOpen = $("sheet").open;
  data ||= await api(remotePath(a));
  if (!me || session !== csrf || form !== $("edit").onsubmit || (wasOpen && !$("sheet").open)) return;
  a = data.session;
  const d = device(a.targets[0].device_id),
    active = a.state === "approved" && a.applicant === me.user_id && remoteReady(d);
  const tabs = row();
  tabs.classList.add("remoteTabs");
  for (const [k, label] of [
    ["terminal", "诊断终端"],
    ["service", "服务启停"],
    ["files", "报告文件"],
    ["audit", "审计回放"],
  ]) {
    const b = button(label, () => openRemote(a, k));
    b.setAttribute("aria-pressed", tab === k);
    tabs.append(b);
  }
  const contents = [
    tabs,
    pair(
      a.ticket + " · " + approvalState(a),
      a.applicant + " · " + remoteScope(a) + " · 截止 " + time(a.redeem_by),
    ),
  ];
  const footer = [
    button("返回设备", () => remoteDesk(d)),
    button("审批详情", () => review(a)),
    refreshRecord("刷新", () => openRemote(a, tab)),
  ];
  if (a.state === "approved" && (orgRole("approver") || a.applicant === me.user_id))
    footer.push(endRemote(a));
  const run = (label, kind) =>
    button(
      label,
      async () => {
        const current = $("edit").onsubmit;
        const updated = await api(remotePath(a), { kind });
        if (me && session === csrf && current === $("edit").onsubmit && $("sheet").open)
          await openRemote(a, tab, updated);
      },
      "primary",
    );
  if (tab === "terminal") {
    const entries = data.events.filter(
      (e) => e.action === "remote_event" && e.details.kind !== "confirm_stop",
    );
    contents.push(node("small", "muted", "只读终端 · 数据来自已上报的采样，每次查询均留存快照。"));
    if (active) contents.push(row(...["overview", "metrics", "services"].map((k) => run(remoteKinds[k], k))));
    else
      contents.push(
        node("p", "guide", "当前仅可查阅历史。新增诊断须由已获授权的申请人在设备在线且采样新鲜时进行。"),
      );
    if (!entries.length) contents.push(node("pre", "remoteConsole", "暂无诊断记录"));
    for (const e of entries.reverse()) contents.push(node("pre", "remoteConsole", remoteText(e)));
  } else if (tab === "service") {
    const confirmed = data.events.find((e) => e.details.kind === "confirm_stop");
    if (confirmed) {
      const alert = alerts.find((x) => x.alert_id === confirmed.details.result.alert_id);
      contents.push(node("pre", "remoteConsole", remoteText(confirmed)), alert && remoteIncident(alert));
    } else if (a.parameters.purpose === "field_stop") {
      contents.push(
        node(
          "p",
          "guide",
          "现场操作后，等待服务停止、探针异常及新告警。确认只记录证据，恢复由独立工单审批。",
        ),
      );
      if (active) contents.push(row(run("核验现场停服", "confirm_stop")));
    }
    contents.push(...serviceBindings(readiness(d)), row(button("服务与处置方案", () => remoteServices(d))));
  } else if (tab === "files") contents.push(...remoteFiles(data));
  else contents.push(...remotePlayback(data.events));
  contents.push(sheetActions(...footer));
  sheet("远程会话 · " + d.name, contents, [], "remote");
}
