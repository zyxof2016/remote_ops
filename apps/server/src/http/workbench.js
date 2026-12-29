// A plan is a maximum grant. Only the applicant's live browser can use it.
let workRooms = null,
  station = null;
const workNames = {
  overview: "设备概况",
  metrics: "性能指标",
  services: "探针状态",
  maintenance: "计划维护",
  document: "文档交付",
  terminal: "审计终端",
};
Object.assign(remoteKinds, {
  join: "进入工作台",
  leave: "离开工作台",
  begin: "维护前检查",
  accept: "维护验收",
  preview: "复核维护文档",
  document: "签发领取凭证",
  collect: "现场领取",
  receipt: "校验并签收",
  terminal: "签发终端凭证",
  redeem: "网关接入",
  recorded: "录像归档",
  recording: "查看录像",
});
Object.assign(messages, {
  gateway_login_failed: "独立网关凭据无效，请核对后重试。",
  terminal_offline: "终端已断开或网关暂时不可用，请刷新工作台并核对录像状态。",
  recording_changed: "录像校验未通过，已拒绝回放。",
  not_in_plan: "本次授权未包含该操作。",
  room_busy: "另一浏览器正在使用此会话。请离开原页面或等待 45 秒释放。",
  lease_expired: "在线授权已失效，请刷新后重新进入。",
  ticket_used: "本次凭证已领取，请核对记录。",
  gateway_unavailable: "此设备未配置受审计终端网关。",
  already_processed: "已处理此请求，请刷新查看记录。",
  document_changed: "文档校验失败，已停止交付。",
});
const planLabel = (p) => (p.host ? "Teleport 审计关联" : p.actions.map((k) => workNames[k]).join("、"));
const docLabel = (d) => d.name + " · v" + d.revision + " · " + d.bytes + " B";
const workPath = (a) => "/remote-sessions/" + encodeURIComponent(a.approval_id) + "/work";
const workAction = (a, action, extra = {}) => api(workPath(a), { action, ...extra });
const workTime = () => Date.now() + (workRooms?.offset || 0);
async function previewDocument(a, pre) {
  if (!pre.hidden) {
    pre.hidden = true;
    pre.textContent = "";
    return;
  }
  const token = csrf,
    v = await workAction(a, "preview");
  if (me && token === csrf && pre.isConnected) {
    pre.textContent = v.text;
    pre.hidden = false;
  }
}
function pickPlan() {
  const choices = devices.filter(remoteReady).map((d) => [d.device_id, d.name + " · " + d.asset_code]);
  const pick = field("设备", "device", "", choices);
  sheet(
    "选择维护设备",
    [pick, sheetActions(button("下一步", () => requestPlan(device(pick.lastChild.value)), "primary"))],
    [],
    "remote",
  );
}
function requestPlan(d) {
  const existing = remoteSessions(d).find(remoteOwn);
  if (existing) return review(existing);
  const probes = (d.services || []).filter((s) => s.health === "healthy").map((s) => [s.target, s.target]);
  const checks = node("div", "workChecks"),
    inputs = {};
  for (const [k, name] of Object.entries(workNames)) {
    const line = node("label"),
      input = node("input");
    input.type = "checkbox";
    input.name = k;
    input.disabled =
      (k === "maintenance" && !probes.length) ||
      (k === "terminal" && workRooms?.gateway_device !== d.device_id);
    input.checked = !input.disabled && ["overview", "metrics", "services", "maintenance"].includes(k);
    line.append(input, k === "terminal" && workRooms?.isolated && !input.disabled ? "隔离终端 · 录像" : name);
    checks.append(line);
    inputs[k] = input;
  }
  const service = field("维护验收探针", "probe", "", probes),
    recovery = field("异常处理预案", "recovery");
  recovery.lastChild.maxLength = 240;
  const file = field("选择维护文档 · UTF-8 TXT，最大 16 KiB", "attachment", "", null, "file");
  file.lastChild.accept = ".txt,text/plain";
  const changeScope = () => {
    for (const el of [service, recovery]) el.hidden = el.lastChild.disabled = !inputs.maintenance.checked;
    file.hidden = file.lastChild.disabled = !inputs.document.checked;
  };
  checks.onchange = changeScope;
  changeScope();
  const review = field("审批方式", "reviewMode", "single", [
    ["single", "单人复核"],
    ["dual", "双人复核 · 两名审批人分别批准"],
  ]);
  const start = dateInput("最早执行时间（本地）", "start", 0);
  const windowSize = field("审批及执行窗口", "window", "4", [
    ["2", "2 小时"],
    ["4", "4 小时"],
    ["8", "8 小时"],
  ]);
  const limit = field("进入后操作时长", "minutes", "30", [
    ["15", "15 分钟"],
    ["30", "30 分钟"],
    ["60", "60 分钟"],
  ]);
  sheet(
    "新建维护计划",
    [
      facts([
        ["设备", d.name + " · " + d.asset_code],
        ["部署", d.deployment_id],
      ]),
      node(
        "p",
        "guide",
        "可提前预约。复核和操作均须在截止前完成，操作时长从首次开始会话计时。维护只核验健康，现场变更和故障恢复各自按原流程授权。",
      ),
      checks,
      !inputs.terminal.disabled &&
        workRooms?.isolated &&
        node("small", "muted", "终端只连接无特权隔离容器。独立网关登录后强制录像，断开即销毁环境。"),
      inputs.terminal.disabled && node("small", "muted", "本设备尚未配置受审计终端网关。"),
      service,
      recovery,
      file,
      start,
      review,
      windowSize,
      limit,
      ticket(),
      reason(),
      sheetActions(button("返回设备", () => remoteDesk(d))),
    ],
    [
      [
        "提交计划",
        async (f, key) => {
          const actions = Object.keys(inputs).filter((k) => inputs[k].checked && !inputs[k].disabled);
          if (!actions.length) throw Error("至少选择一项操作。");
          const starts = new Date(f.start).getTime(),
            end = starts + Number(f.window) * 3600000;
          if (starts < Date.now() - 300000 || end > Date.now() + 86400000)
            throw Error("请调整开始时间，截止时间必须在未来 24 小时内。");
          const parameters = {
            purpose: "workbench",
            starts_at: iso(starts),
            minutes: Number(f.minutes),
            actions,
            ...(f.reviewMode === "dual" ? { dual_review: true } : {}),
          };
          if (actions.includes("maintenance"))
            Object.assign(parameters, { probe: f.probe, recovery: f.recovery });
          if (actions.includes("document")) {
            const data = file.lastChild.files[0];
            if (!data || !data.size || data.size > 16384 || !data.name.endsWith(".txt"))
              throw Error("请选择 1 至 16384 字节的 .txt 文档。");
            let text;
            try {
              text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
                await data.arrayBuffer(),
              );
            } catch {
              throw Error("请将文件保存为 UTF-8 纯文本。");
            }
            parameters.document = { name: data.name, text };
          }
          const target = {
            device_id: d.device_id,
            deployment_id: d.deployment_id,
            device_version: d.version,
          };
          const a = await api(
            "/approvals",
            {
              action: "remote_session",
              parameters,
              targets: [target],
              ticket: f.ticket,
              reason: f.reason,
              redeem_by: iso(end),
              authorized_until: iso(end),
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
async function liveRooms() {
  const token = csrf,
    info = await api("/workbench");
  if (!me || csrf !== token) return;
  const parts = [
    node(
      "p",
      "guide",
      "显示当前有权查看的会话。45 秒未收到工作台心跳即转为离线。离开不延长授权。Teleport 外部会话需另行确认断开。",
    ),
  ];
  for (const r of info.items) {
    const a = taskFor(r.id);
    if (!a) continue;
    const d = device(a.targets[0].device_id);
    parts.push(
      pair(
        (r.online ? "在线" : "离线") + " · " + d.name + " · " + a.applicant,
        a.ticket + " · 最近在线 " + time(r.seen) + " · 到期 " + time(r.deadline),
      ),
      row(
        button("查看工作台", () => launchStation(a, "plan")),
        button("查看审批", () => review(a)),
        (orgRole("approver") || a.applicant === me.user_id) && endRemote(a),
      ),
    );
  }
  if (parts.length === 1) parts.push(node("p", "muted", "当前没有已开始的有效会话。"));
  parts.push(sheetActions(refreshRecord("刷新会话", liveRooms)));
  sheet("在线会话", parts, [], "remote");
}
function stopStation(leave) {
  const s = station;
  if (!s) return;
  station = null;
  s.consoleDialog?.close();
  clearInterval(s.clock);
  clearInterval(s.poll);
  if (leave && s.joined && me) workAction(s.data.session, "leave").catch(() => {});
  document.querySelector("main").classList.remove("working");
  $("station").replaceChildren();
  $("station").hidden = true;
}
async function stationSync(s, pulse = false) {
  if (s !== station) return;
  if (s.loading) {
    if (!pulse) s.again = true;
    return;
  }
  const wasJoined = s.joined;
  s.loading = true;
  try {
    if (s.joined && pulse) {
      try {
        await workAction(s.data.session, "pulse");
      } catch (err) {
        s.joined = false;
        show(err.message, true);
      }
    }
    const [data, rooms] = await Promise.all([api(remotePath(s.data.session)), api("/workbench")]);
    if (s !== station) return;
    rooms.offset = Date.parse(rooms.now) - Date.now();
    workRooms = rooms;
    const prior = s.data.session.state,
      last = s.data.events.length,
      running = s.running;
    s.data = data;
    s.room = rooms.items.find((r) => r.id === s.id);
    s.running = !!s.room?.online;
    const active = wasJoined;
    s.joined = !!(s.joined && s.running && s.room?.mine && data.session.state === "approved");
    if (!s.joined && s.consoleDialog?.getAttribute("aria-label") === "隔离终端") s.consoleDialog.close();
    if (
      !pulse ||
      prior !== data.session.state ||
      last !== data.events.length ||
      running !== s.running ||
      active !== s.joined
    )
      drawStation(s);
  } catch (err) {
    if (s === station) {
      stopStation(false);
      show(err.message, true);
    }
  } finally {
    s.loading = false;
    if (s.again && station === s) {
      s.again = false;
      await stationSync(s);
    }
  }
}
async function launchStation(a, tab) {
  const token = csrf;
  const data = await api(remotePath(a));
  if (!me || token !== csrf) return;
  if (station?.id !== a.approval_id) stopStation(true);
  $("sheet").close();
  if (view !== "remote") {
    view = "remote";
    query = group = status = approvalSource = "";
    selectedResult = null;
    page = 0;
    render();
  }
  const hash = "#remote/" + a.approval_id;
  if (location.hash !== hash) history.pushState(null, "", hash);
  const s = station || { id: a.approval_id, joined: false };
  station = s;
  s.data = data;
  s.tab = tab;
  $("station").hidden = false;
  document.querySelector("main").classList.add("working");
  clearInterval(s.clock);
  clearInterval(s.poll);
  s.clock = setInterval(() => workClock(s), 1000);
  s.poll = setInterval(() => stationSync(s, true), 12000);
  await stationSync(s);
  window.scrollTo(0, 0);
}
function workClock(s) {
  if (station !== s || !s.clockLabel) return;
  const a = s.data.session;
  const left = Math.max(0, Math.ceil((Date.parse(s.room?.deadline || a.redeem_by) - workTime()) / 1000));
  const start = Date.parse(a.parameters.starts_at);
  const waiting = start > workTime();
  s.clockLabel.textContent =
    a.state !== "approved"
      ? approvalState(a)
      : waiting
        ? "预约于 " + time(start)
        : s.room
          ? "剩余 " + Math.floor(left / 60) + " 分 " + (left % 60) + " 秒"
          : "授权至 " + time(a.redeem_by);
  if (a.state === "approved" && ((left === 0 && !s.expired) || (s.waiting && !waiting))) {
    s.expired = !left;
    s.waiting = waiting;
    if (!left) s.joined = false;
    stationSync(s);
  }
}
const issued = (s, k) => s.data.events.some((e) => e.details.kind === k);
function stationStatus(s) {
  const a = s.data.session;
  if (a.state !== "approved") return approvalState(a);
  if (s.expired) return "已过期";
  if (s.waiting) return "等待执行";
  if (s.running) return "在线";
  return s.room || issued(s, "join") ? "已离线" : "未进入";
}
const hexText = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
async function handoff(s, kind) {
  const a = s.data.session,
    p = a.parameters;
  const token = hexText(crypto.getRandomValues(new Uint8Array(32)));
  const digest = hexText(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  const reply = await workAction(a, kind, { digest });
  if (station !== s) return;
  const t = a.targets[0],
    info = { approval_id: a.approval_id, device_id: t.device_id, deployment_id: t.deployment_id, token };
  if (kind === "terminal") {
    const link = node("a", "primary", "打开受审计终端");
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.href = reply.url + "#" + new URLSearchParams(info);
    sheet(
      "终端交接",
      [
        node(
          "p",
          "guide",
          "网关需独立确认操作人并开启录像。保持工作台在线。凭证至 " + time(reply.until) + " 有效。",
        ),
        sheetActions(link),
      ],
      [],
      "remote",
    );
  } else {
    const packed = JSON.stringify({ ...info, sha256: p.document.sha256 });
    const url = URL.createObjectURL(new Blob([packed], { type: "application/json" })),
      link = node("a");
    link.href = url;
    link.download = "receipt-" + a.approval_id + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 15000);
    show(
      "一次性领取凭证已生成，至 " + time(reply.until) + " 有效。通过私密渠道交给现场人员，保持工作台在线。",
    );
  }
  await stationSync(s);
}
function drawStation(s) {
  if (station !== s) return;
  const a = s.data.session,
    p = a.parameters,
    t = a.targets[0],
    d = device(t.device_id),
    events = s.data.events;
  const root = $("station"),
    top = node("div", "workHead"),
    panes = node("div", "workBody"),
    main = node("div", "workPane"),
    side = node("div", "workSide");
  const own = a.applicant === me.user_id,
    valid = a.state === "approved";
  s.waiting = Date.parse(p.starts_at) > workTime();
  const permitted = own && valid && !s.waiting && !s.expired && remoteReady(d);
  const live = s.joined && permitted;
  async function act(k) {
    show();
    await workAction(a, k);
    if (station !== s) return;
    if (k === "join") s.joined = true;
    await stationSync(s);
  }
  const doIt = (label, k, cls = "primary") => button(label, () => act(k), cls);
  s.clockLabel = node("strong", "workTime");
  const controls = row(
    button("返回列表", () => change("remote")),
    button("刷新会话", () => stationSync(s)),
    permitted && !live && doIt(s.room ? "重新进入" : "开始会话", "join"),
    valid && (own || orgRole("approver")) && endRemote(a),
  );
  top.append(
    row(node("h2", "", d.name + " · " + d.asset_code), s.clockLabel),
    row(
      node(
        "small",
        "",
        a.ticket + (p.host ? "　/　" : "　/　会话") + stationStatus(s) + "　/　设备" + labels[d.link],
      ),
      controls,
    ),
  );
  workClock(s);
  const tabs = row();
  tabs.classList.add("remoteTabs");
  for (const [k, label] of [
    ["plan", "维护计划"],
    ["terminal", p.host ? "主机审计" : "终端诊断"],
    ["files", "文件交付"],
    ["service", "服务管理"],
    ["audit", "审计回放"],
  ]) {
    if (p.host && (k === "files" || k === "service")) continue;
    const b = button(label, async () => {
      s.tab = k;
      await stationSync(s);
    });
    b.setAttribute("aria-pressed", s.tab === k);
    tabs.append(b);
  }
  main.append(tabs);
  const has = (k) => p.actions.includes(k);
  const readyToIssue = !has("maintenance") || (issued(s, "begin") && !issued(s, "accept"));
  if (live && !readyToIssue && ["terminal", "files"].includes(s.tab) && !issued(s, "accept"))
    main.append(node("p", "guide", "交接凭证须在维护前检查通过后签发。请先进入「维护计划」。"));
  if (!live)
    main.append(
      node(
        "p",
        "guide",
        !valid
          ? "仅可查阅已有记录。"
          : !own
            ? "监管视图 · 只有申请人可以执行计划。"
            : s.waiting
              ? "尚未进入预约时间。"
              : !remoteReady(d)
                ? "等待设备在线且采样新鲜。"
                : "点击「" +
                  (s.room ? "重新进入" : "开始会话") +
                  "」后可执行获批操作。关闭页面 45 秒后停止在线授权。",
      ),
    );
  if (s.tab === "plan") {
    const steps = node("div", "workSteps");
    for (const [k, label] of [
      ...(p.dual_review ? [["first_review", "初审"]] : []),
      ["review", p.dual_review ? "终审" : "独立审批"],
      ["join", "进入会话"],
      ...(has("maintenance") ? [["begin", "维护前检查"]] : []),
      ...(has("document") ? [["receipt", "文档签收"]] : []),
      ...(has("maintenance") ? [["accept", "维护验收"]] : []),
    ]) {
      const done = k === "review" ? !!a.reviewer && a.state !== "denied" : issued(s, k);
      steps.append(node("span", done ? "done" : "", (done ? "✓ " : "") + label));
    }
    main.append(
      steps,
      facts([
        ["维护内容", a.reason],
        ["最早执行", time(p.starts_at)],
        ["最晚截止", time(a.redeem_by)],
        ["操作时长", p.minutes + " 分钟"],
        ...(p.probe
          ? [
              ["验收探针", p.probe],
              ["异常预案", p.recovery],
            ]
          : []),
        ...(p.document ? [["交付文件", docLabel(p.document)]] : []),
      ]),
    );
    if (p.probe) {
      main.append(
        node(
          "small",
          "muted",
          "完成维护前检查后，在现场实施获批事项。验收需检查后的新心跳、新健康采样及文档签收。不会自动启停服务或抑制告警。",
        ),
      );
      if (live && !issued(s, "accept"))
        main.append(
          row(
            !issued(s, "begin")
              ? doIt("开始维护检查", "begin")
              : has("document") && !issued(s, "receipt")
                ? button(
                    "前往文件交付",
                    () => {
                      s.tab = "files";
                      drawStation(s);
                    },
                    "primary",
                  )
                : doIt("核验维护结果", "accept"),
          ),
        );
      if (issued(s, "accept"))
        main.append(
          node("p", "guide", "维护验收已通过 · " + time(events.find((e) => e.details.kind === "accept").at)),
        );
    }
    if (live)
      main.append(
        row(
          button(p.host ? "查看主机审计" : "查看诊断", () => {
            s.tab = "terminal";
            drawStation(s);
          }),
        ),
      );
  } else if (s.tab === "terminal") {
    if (["overview", "metrics", "services"].some(has)) main.append(node("h3", "", "只读诊断"));
    const choices = ["overview", "metrics", "services"].filter(has);
    if (live)
      main.append(
        row(
          ...choices.map((k) =>
            button(
              workNames[k],
              async () => {
                await api(remotePath(a), { kind: k });
                await stationSync(s);
              },
              "primary",
            ),
          ),
        ),
      );
    if (!p.host && !choices.length && !has("terminal"))
      main.append(node("small", "muted", "本次没有诊断授权。"));
    if (p.host) hostAudit(s, main);
    else if (isolatedPlan(p)) {
      main.append(
        node("h3", "", "隔离终端"),
        node(
          "p",
          "guide",
          "独立登录 · 屏幕全程录像 · 仅限本次批准的隔离容器。断开即销毁，不可访问宿主机和外部网络。",
        ),
      );
      if (issued(s, "recorded")) main.append(row(button("查看终端录像", () => screenReplay(s), "primary")));
      else if (issued(s, "redeem"))
        main.append(node("small", "muted", "本次交接已使用。终端断开后请在审计回放中核对录像归档。"));
      else if (live && readyToIssue)
        main.append(row(button("连接隔离终端", () => sandboxLogin(s), "primary")));
    } else if (has("terminal")) {
      main.append(node("p", "guide", "独立登录 · 强制录像 · " + p.gateway));
      if (live && readyToIssue && !issued(s, "redeem"))
        main.append(row(button("申请终端交接", () => handoff(s, "terminal"), "primary")));
    } else main.append(node("small", "muted", "外部终端未授权。仅提供选定的遥测快照。"));
    for (const e of events.filter((e) => e.action === "remote_event").reverse())
      main.append(node("pre", "remoteConsole", remoteText(e)));
  } else if (s.tab === "files") {
    if (p.document) {
      const pre = node("pre", "remoteConsole");
      pre.hidden = true;
      main.append(
        node("h3", "", "受控文档"),
        facts([
          ["文件", docLabel(p.document)],
          ["SHA-256", p.document.sha256],
          [
            "状态",
            issued(s, "receipt")
              ? "已签收"
              : issued(s, "collect")
                ? "已领取，待回执"
                : issued(s, "document")
                  ? "已签发凭证"
                  : "待交付",
          ],
        ]),
        node(
          "small",
          "muted",
          "现场人员在受控设备上使用 receive_document.py 领取。凭证 120 秒有效，重新签发会使旧凭证失效。文档仅作阅读，不执行。",
        ),
        row(
          button("查看正文", () => previewDocument(a, pre)),
          live &&
            readyToIssue &&
            !issued(s, "collect") &&
            button(
              issued(s, "document") ? "重新签发凭证" : "签发领取凭证",
              () => handoff(s, "document"),
              "primary",
            ),
        ),
        pre,
      );
    }
    main.append(node("h3", "", "会话报告"), ...remoteFiles(s.data));
  } else if (s.tab === "service") {
    main.append(
      node("h3", "", "服务状态"),
      node("small", "muted", "服务启动、重启需另行独立审批。当前会话不会扩大本机授权。"),
      ...serviceBindings(readiness(d)),
      row(
        button("服务与故障工单", () => remoteServices(d)),
        button("查看探针", () => serviceDetail(d)),
      ),
    );
  } else {
    if (p.host) hostAudit(s, main);
    else if (issued(s, "recorded") && isolatedPlan(p)) {
      main.append(
        row(
          button("查看终端录像", () => screenReplay(s), "primary"),
          node("small", "muted", "屏幕录像 · 播放前核验 SHA-256"),
        ),
      );
    } else if (issued(s, "recorded"))
      main.append(
        row(
          button("打开网关录像", async () => {
            const v = await workAction(a, "recording");
            if (station === s) window.open(v.url, "_blank", "noopener,noreferrer");
          }),
        ),
      );
    main.append(...remotePlayback(events));
  }
  side.append(
    node("h3", "", "授权范围"),
    pair(a.applicant + "  /  " + reviewLabel(a), planLabel(p)),
    pair("部署编号", t.deployment_id),
    row(
      button("审批详情", () => review(a)),
      copyApprovalLink(a),
    ),
    node("h3", "", "最近操作"),
  );
  for (const e of events.slice(-6).reverse()) {
    const item = pair(remoteTitle(e), time(e.at) + " · " + e.actor);
    item.classList.add("remoteRecord");
    side.append(item);
  }
  panes.append(main, side);
  root.replaceChildren(top, panes);
}
