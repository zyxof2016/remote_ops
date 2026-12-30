"use strict";
const $ = (id) => document.getElementById(id);
const paths = {
  organizations:"M4 21V3h11v18M15 9h5v12M2 21h20M8 7h3M8 11h3M8 15h3",
  users: "M10 12a4 4 0 1 1 0-8 4 4 0 1 1 0 8 M3 21v-2a7 5 0 0 1 14 0v2 M20 8v6 M17 11h6",
  versions: "M3 7l9-4 9 4-9 4z M3 12l9 4 9-4 M3 17l9 4 9-4",
  installers: "M3 7l9-4 9 4v10l-9 4-9-4z M3 7l9 4 9-4 M12 11v10 M8 5l9 4",
  rules: "M4 6h6 M14 6h6 M4 12h2 M10 12h10 M4 18h10 M18 18h2 M10 4h4v4h-4z M6 10h4v4H6z M14 16h4v4h-4z",
  shifts: "M2 19q0-6 6-6t6 6 M11 7a3 3 0 1 0-6 0 3 3 0 0 0 6 0 M15 4a3 3 0 1 1 0 6 M16 13q5 0 5 6",
  releases: "M12 15V3 M7 8l5-5 5 5 M4 13v7h16v-7",
  audit: "M4 3h14v7 M4 3v18h7 M8 7h6 M8 11h3 M20 16a4 4 0 1 0-8 0 4 4 0 1 0 8 0 M19 19l3 3",
  devices: "M3 3h18v13H3z M7 21h10 M12 16v5 M6 10h3l2-4 3 7 2-3h2",
  groups: "M3 5h7l2 3h9v12H3z M3 10h18",
  alerts: "M4 17h16l-2-4V9a6 6 0 0 0-12 0v4z M10 20q2 3 4 0 M12 2v1",
  windows: "M3 5h18v16H3z M7 3v4 M17 3v4 M3 11h18 M7 15h2 M13 15h3",
  approvals: "M8 4H4v17h16V4h-4 M8 2h8v5H8z M8 14l3 3 5-6",
  bindings: "M12 2l9 4v5q0 7-9 11-9-4-9-11V6z M8 12l3 3 5-6",
  plus: "M5 12h14 M12 5v14",
  search: "M17 17l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0",
  refresh: "M3 11a9 9 0 0 1 16-5l2 3 M21 3v6h-6 M21 13a9 9 0 0 1-16 5l-2-3 M3 21v-6h6",
  link: "M2 12h5l3-8 4 16 3-8h5",
};
function node(tag, cls = "", text) {
  const n = document.createElement(tag);
  n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
function icon(name) {
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg"),
    path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.75",
    "stroke-linejoin": "round",
    "stroke-linecap": "round",
    "aria-hidden": "true",
  }))
    svg.setAttribute(k, v);
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}
for (const logo of document.querySelectorAll(".logo")) {
  const mark = icon("link");
  mark.style.cssText = "color:#10283e;background:#53e0c2;border-radius:10px;padding:4px";
  logo.append(mark, "Remote Ops");
}
const titles = {
  desk: "值班工作台",
  duty:"交接班",
  inbox: "站内通知",
  remote: "远程运维",
  devices: "设备台账",
  groups: "设备分组",
  patrol: "巡视工作台",
  plans: "巡视计划",
  templates: "巡视模板",
  reports: "巡视记录",
  findings: "异常跟踪",
  probes: "服务健康",
  rules: "告警规则",
  alerts: "告警记录",
  routes: "通知设置",
  shifts: "值班排班",
  incidents: "故障工单",
  repairs: "处置方案",
  approvals: "审批中心",
  windows: "维护窗口",
  tasks: "实施任务",
  releases: "升级与回退",
  versions: "Agent 版本",
  installers: "安装包管理",
  organizations: "组织管理",
  users: "用户管理",
  bindings: "角色授权",
  audit: "审计日志",
};
const roles = {
  viewer: "查看人员",
  patrol_operator: "巡视执行员",
  patrol_manager: "巡视管理员",
  operator: "值班运维",
  monitoring_admin: "监控管理员",
  device_admin: "设备管理员",
  security_admin: "安全管理员",
  approver: "审批人",
  auditor: "审计员",
  release_manager: "发布管理员",
};
const labels = {
  rollout: "灰度发布",
  schedule: "值班排班",
  rule_change: "规则变更",
  running: "发布中",
  superseded: "已转入回退",
  restored: "已回退",
  paused: "已暂停",
  completed: "已完成",
  ready: "待部署",
  waiting: "等待放行",
  verified: "验收通过",
  verifying: "验收中",
  unconfirmed: "待核实",
  critical: "紧急",
  warning: "警告",
  info: "提示",
  cpu_pct: "CPU 使用率",
  memory_pct: "内存使用率",
  online: "在线",
  offline: "离线",
  lost: "失联",
  unknown: "未知",
  healthy: "健康",
  unhealthy: "异常",
  enabled: "已启用",
  quarantined: "已隔离",
  disabled: "已停用",
  retired: "已退役",
  pending: "待启用",
  fresh: "新鲜",
  stale: "已过期",
  delivered: "已送达",
  active: "生效中",
  revoked: "已撤销",
  expired: "已过期",
  staged: "待切换",
  approved: "已批准",
  denied: "已拒绝",
  firing: "告警中",
  recovered: "已恢复",
  linux_x86_64: "Linux x86_64",
  linux_arm64: "Linux ARM64",
  windows_x86_64: "Windows x86_64",
  service_down: "服务异常",
  cpu_high: "CPU 持续过高",
  move_group: "移动设备",
  bind_role: "角色授权",
  rotate: "轮换证书",
  maintenance_window: "维护窗口",
  submitted: "已提交",
  failed: "失败",
  cancelled: "已取消",
  queued: "排队中",
};
const messages = {
  shift_conflict: "同一组内该层级或人员已有排班，请核对时间。",
  recovery_mismatch: "原批次、部署或目标版本已经变化，请重新核对。",
  rule_busy: "请先处理当前告警，或确认自定义规则未超过 32 条。",
  wave_pending: "请先验收当前批次。",
  invalid_device: "请核对设备名称、资产编号、负责人及平台。负责人 ID 仅支持英文、数字、下划线和短横线。",
  invalid_request: "提交的数据格式不正确，请检查必填项和时间范围。",
  invalid_range: "结束时间必须晚于开始时间，请缩小查询范围。",
  cursor_expired: "查询范围已变化，请刷新后重试。",
  idempotency_conflict: "本次提交与上次内容不一致，请先核对操作记录。",
  invalid_login: "用户名或密码不正确，或账号尚未获得有效授权。",
  login_expired: "登录验证已过期或权限已变化，请重新登录。",
  mfa_enforced: "组织强制启用 MFA，无法关闭个人验证。",
  mfa_enrollment_required: "组织要求先绑定验证器，请从控制台登录。",
  login_required: "登录已过期，请重新登录。",
  forbidden: "当前账号没有此权限。",
  self_approval: "申请人和授权受益人不能审批此申请。",
  not_found: "记录不存在或已不在授权范围内。",
  policy_changed: "权限已变化，请刷新页面。",
  version_conflict: "记录已更新，请刷新后重试。",
  invalid_state: "当前状态无法执行此操作，请刷新后重试。",
  invalid_scope: "请核对目标、人员、规则和有效时间。",
  activation_already_processed: "生成请求已处理，若未收到激活码，请重新生成。",
  enrollment_unavailable: "接入服务暂不可用，请联系管理员。",
  provisioning_required: "需由部署人员先完成证书预置。",
  resource_conflict: "记录冲突，请检查编号是否重复。",
  too_many_attempts: "尝试次数过多，请稍后再试。",
  approval_unavailable: "审批已使用、过期或失效。",
  approval_mismatch: "当前参数与批准内容不一致。",
};
let csrf = "",
  me,
  devices = [],
  groups = [],
  alerts = [],
  approvals = [],
  windows = [],
  bindings = [];
let view = "desk",
  approvalSource = "",
  selectedResult = null,
  generation = 0,
  page = 0,
  query = "",
  group = "",
  status = "",
  timer,
  lastSync,
  unavailable = false;
const needsAttention = (d) =>
  d.state === "enabled" &&
  (d.link !== "online" || d.freshness !== "fresh" || d.degraded || d.health === "unhealthy");
const pendingApproval = (a) => a.state === "pending" && !a.consumed;
const notTaken = (a) => a.state === "firing" && !a.ack_by;
const filters = {
  devices: [
    ["attention", "需排查", needsAttention],
    ["online", "在线", (d) => d.link === "online"],
    ["pending", "待启用", (d) => d.state === "pending"],
    ["offline", "离线", (d) => d.link === "offline"],
    ["lost", "失联", (d) => d.link === "lost"],
    ["unknown", "连接未知", (d) => d.link === "unknown"],
    ["stale", "数据过期", (d) => d.freshness === "stale"],
    ["degraded", "采集降级", (d) => d.degraded],
    ["unhealthy", "业务异常", (d) => d.health === "unhealthy"],
    ...["enabled", "quarantined", "disabled", "retired"].map((k) => [k, labels[k], (d) => d.state === k]),
  ],
  alerts: [
    ["unclaimed", "待接手", notTaken],
    ["firing", "告警中", (a) => a.state === "firing"],
    ["mine", "我已接手", (a) => a.state === "firing" && a.ack_by === me.user_id],
    ["failed", "通知失败", (a) => a.notification?.status === "failed"],
    ["recovered", "已恢复", (a) => a.state === "recovered"],
  ],
  incidents: [
    ["mine", "我的工单", (c) => mine(c)],
    ["open", "未结单", (c) => activeCase(c)],
    ["verifying", "待验证", (c) => c.state === "verifying"],
    ["closed", "已结单", (c) => c.state === "closed"],
  ],
  inbox: [["unread", "未读", (n) => !n.read]],
  tasks: ["ready", "verifying", "unconfirmed", "verified", "restored", "failed"].map((k) => [
    k,
    labels[k],
    ({ t }) => t.state === k,
  ]),
  approvals: [
    ["review", "待我审批", (a) => ownReview(a)],
    ["execute", "待我执行", (a) => toExecute(a)],
    ["pending", "待审批", pendingApproval],
    ["revoked", "已撤回", (a) => !a.consumed && a.state === "revoked"],
    ["mine", "我申请的", (a) => a.applicant === me.user_id],
    ["consumed", "已执行", (a) => a.consumed],
    ["denied", "已拒绝", (a) => a.state === "denied"],
    ["expired", "已过期", (a) => !a.consumed && a.state === "expired"],
  ],
  releases: ["running", "paused", "completed", "failed", "superseded"].map((k) => [k, labels[k], (b) => b.state === k]),
};
const fits = (item) => !status || !!filters[view]?.find(([key]) => key === status)?.[2](item);
function monitorLink(d) {
  const a = node("a", "link", "监控");
  a.setAttribute("aria-label", "查看监控 · " + d.name);
  a.href = "/?device=" + encodeURIComponent(d.device_id) + "#" + routeName();
  return a;
}

const time = (t) => (t ? new Date(t).toLocaleString("zh-CN", { hour12: false }) : "—");
const device = (id) => devices.find((d) => d.device_id === id);
const groupName = (id) => groups.find((g) => g.group_id === id)?.name || id;
const can = (role, d) =>
  me.grants.some(
    (g) =>
      g.role === role &&
      (g.scope === "org" ||
        (d && (g.scope === "group" ? g.group_id === d.group_id : g.device_id === d.device_id))),
  );
const orgRole = (role) => can(role, null);
const show = (msg = "", error = false) => {
  $("notice").textContent = msg;
  $("notice").className = error ? "error" : "";
};
function clearSession() {
  clearPatrol();
  resetLogin();
  personalFactor=null;
  stopStation(false);workRooms=null;accessData=null;focusAsset="";$("opsSummary").replaceChildren();
  clearTimeout(timer);
  generation++;
  csrf = "";
  me = null;
  lastSync = null;
  unavailable = false;
  query = group = status = approvalSource = "";
  afterSync = null;
  selectedResult = null;
  page = 0;
  view = "desk";
  $("reconnect").hidden = true;
  devices = [];
  groups = [];
  alerts = [];
  approvals = [];
  windows = [];
  bindings = [];
  stage = {};
  auditFilter = null;
  releaseTab = "batches";
  $("sheet").close();
  document.title = "管理控制台 · Remote Ops";
  $("edit").onsubmit = null;
  for (const k of [
    "dutyPanel", "selectionDock", "journey",
    "requests",
    "fields",
    "reconnect",
    "shortcuts",
    "submitbar",
    "stats",
    "actions",
    "tools",
    "pages",
    "identity",
    "org",
    "avatar",
    "notice",
    "caption",
  ])
    $(k).replaceChildren();
  document.querySelector("tbody").replaceChildren();
  $("loginError").textContent = "";
  $("app").inert = false;
  $("compactOrg").textContent = "";
  $("app").hidden = true;
  $("entry").hidden = true;
  $("entryError").textContent = "";
  $("login").hidden = $("signin").hidden = false;
}
async function api(path, body, opts = {}) {
  const session = csrf;
  const headers = {};
  if (session) headers["X-Console-Session"] = session;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
      headers["Idempotency-Key"] = opts.key || crypto.randomUUID();
    }
    if (opts.etag) headers["If-Match"] = '"' + opts.etag + '"';
    if (opts.version) headers["If-Device-Version"] = opts.version;
  }
  let r;
  try {
    r = await fetch("/api/v1" + path, {
      method: opts.method || (body === undefined ? "GET" : "POST"),
      headers,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12000),
    });
  } catch {
    throw new Error(
      body === undefined
        ? "无法连接平台，请检查网络。"
        : "未收到服务器确认，请先核对结果。重试时保持表单内容不变。",
    );
  }
  const v = await r.json().catch(() => null);
  if (r.ok && v === null) throw new Error("服务器返回的数据不完整，请刷新重试。");
  if (!r.ok) {
    if (session && session === csrf && (r.status === 401 || (r.status === 403 && path === "/me")) && !path.startsWith("/auth/login")) {
      clearSession();
      $("loginError").textContent = "会话已结束，请重新登录。";
    }
    const trace = v?.trace_id || r.headers.get("X-Trace-Id");
    const hint =
      messages[v?.code] ||
      (r.status >= 500 ? "服务暂时不可用，请稍后重试。" : "操作失败，请核对输入和权限。");
    const error = new Error(hint + (trace ? " 跟踪编号 " + trace : ""));
    error.status = r.status;
    error.code = v?.code;
    throw error;
  }
  return v;
}
async function all(path) {
  let out = [],
    cursor;
  do {
    const v = await api(
      path +
        (path.includes("?") ? "&" : "?") +
        "limit=200" +
        (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""),
    );
    out.push(...v.items);
    cursor = v.next_cursor;
  } while (cursor);
  return out;
}
function button(label, fn, cls = "link", symbol) {
  const b = node("button", cls);
  b.type = "button";
  if (symbol) b.append(icon(symbol));
  b.append(label);
  b.onclick = async () => {
    b.disabled = true;
    try {
      await fn();
    } catch (e) {
      if ($("sheet").open) $("sheetError").textContent = e.message;
      else show(e.message, true);
    } finally {
      b.disabled = false;
    }
  };
  return b;
}
function row(...children) {
  const div = node("div", "row");
  div.append(...children.filter(Boolean));
  return div;
}
function pair(title, sub) {
  const d = node("div");
  d.append(node("strong", "", title));
  if (sub) d.append(node("small", "", sub));
  return d;
}
function badge(key, title) {
  const cls = [
    "fresh",
    "delivered",
    "online",
    "healthy",
    "enabled",
    "active",
    "recovered",
    "approved",
    "submitted",
  ].includes(key)
    ? "ok"
    : ["stale", "offline", "lost", "unhealthy", "firing", "failed", "denied"].includes(key)
      ? "bad"
      : ["pending", "quarantined", "staged", "queued"].includes(key)
        ? "wait"
        : "";
  return node("span", "badge " + cls, title || labels[key] || key);
}
function stats() {
  const root = $("stats");
  root.replaceChildren();
  root.hidden = !["desk", "devices", "releases", "patrol"].includes(view);
  if (root.hidden) return;
  const count = (k) => stage.batches.filter((b) => b.state === k).length;
  const tiles = view==="patrol" ? patrolTiles() :
    view === "desk"
      ? deskTiles()
      : view === "devices"
        ? [
            [
              "设备总数",
              devices.length,
              "设备在线 " + devices.filter((d) => d.link === "online").length + " 台",
              "devices",
              "",
              "devices",
              "",
            ],
            [
              "需排查",
              devices.filter(needsAttention).length,
              "连接、采集或业务",
              "link",
              "amber",
              "devices",
              "attention",
            ],
            [
              "活动告警",
              alerts.filter((a) => a.state === "firing").length,
              "待接手 " + alerts.filter(notTaken).length + " 条",
              "alerts",
              "purple",
              "alerts",
              "firing",
            ],
            [
              "待我执行",
              approvals.filter(toExecute).length,
              "待我审批 " + approvals.filter(ownReview).length + " 条",
              "approvals",
              "green",
              "approvals",
              "execute",
            ],
          ]
        : [
            ["发布批次", stage.batches.length, "", "releases", "", "releases", ""],
            ...["running", "paused", "completed"].map((k, i) => [
              labels[k],
              count(k),
              "",
              ["refresh", "alerts", "approvals"][i],
              ["purple", "amber", "green"][i],
              "releases",
              k,
            ]),
          ];
  for (const [title, n, hint, symbol, cls, key, choice] of tiles) {
    const tile = button(
      "",
      () => {
        if (key === "releases") releaseTab = "batches";
        change(key, choice);
      },
      "stat",
    );
    const mark = node("span", "icon " + cls),
      block = node("span", "count");
    block.append(node("small", "", title), node("strong", "", n));
    if (hint) block.append(node("span", "hint", hint));
    mark.append(icon(symbol));
    tile.append(block, mark);
    tile.setAttribute("aria-label", title + " " + n + "，查看列表" + (hint ? "，" + hint : ""));
    root.append(tile);
  }
}
function shortcuts() {
  const bar = $("shortcuts");
  bar.replaceChildren();
  const items =
    view === "devices"
      ? filters.devices.slice(0, 3)
      : view === "releases" && releaseTab !== "batches"
        ? null
        : filters[view];
  bar.hidden = !items;
  if (!items) return;
  const list = {
    devices,
    alerts,
    approvals: approvals.filter(inApprovalSource),
    releases: stage.batches,
    incidents: [...stage.cases,...patrolTicketSummary()],
    inbox: stage.flow.inbox,
    tasks: taskRows(),
  }[view];
  for (const [id, label, pick] of [["", "全部", () => true], ...items]) {
    const b = button(
      label + " " + list.filter(pick).length,
      () => {
        status = id;
        page = 0;
        const menu = $("stateFilter");
        if (menu) menu.value = status;
        draw();
      },
      "",
    );
    b.dataset.choice = id;
    bar.append(b);
  }
}
function markFilters() {
  for (const b of $("shortcuts").children)
    b.setAttribute("aria-pressed", String(b.dataset.choice === status));
  $("reset").hidden = !(query || group || status || approvalSource || selectedResult);
  $("stats")
    .querySelectorAll("button")
    .forEach((b, i) => {
      const id =
        view === "patrol" ? ["","normal","problem","waiting"][i] : view === "devices" ? ["", "attention", null, null][i] : ["", "running", "paused", "completed"][i];
      b.setAttribute("aria-pressed", String(!!id && status === id && !group && !query));
    });
}
function filter(label, options, onchange, current) {
  const s = node("select");
  s.setAttribute("aria-label", label);
  s.add(new Option(label, ""));
  for (const [value, title] of options) s.add(new Option(title, value));
  s.value = current;
  s.onchange = () => {
    onchange(s.value);
    page = 0;
    draw();
  };
  return s;
}
function change(key, choice = "", search = "", { source = "", result = null } = {}) {
  stopStation(true);
  if(key==="routes" && search)noticeTab="internal";
  selectedResult = result;
  $("sheet").close();
  view = key;
  page = 0;
  query = search;
  group = "";
  status = choice;
  approvalSource = key === "approvals" ? source : "";
  show();
  render();
  saveRoute();
  window.scrollTo(0, 0);
}
const inApprovalSource = (a) => !approvalSource || approvalViews[a.action]?.includes(approvalSource);
function render() {
  if (!canView(view)) {
    view = "desk";
    selectedResult = null;
    query = group = status = approvalSource = "";
    page = 0;
  }
  if (group && !groups.some((g) => g.group_id === group)) group = "";
  $("results").dataset.view = view;
  document.title = titles[view] + " · Remote Ops";
  $("heading").textContent = $("trail").textContent = titles[view];
  const nav = document.querySelector("nav");
  nav.replaceChildren();
  let section;
  for (const [key, label] of Object.entries(titles)) {
    section =
      {
        devices: "设备中心",
        patrol: "设备巡视",
        probes: "监控中心",
        alerts: "告警中心",
        incidents: "运维中心",
        windows: "变更中心",
        versions: "Agent 管理",
        organizations: "系统管理",
      }[key] || section;
    if (!canView(key)) continue;
    if (section) nav.append(node("div", "nav-section", section));
    section = "";
    const b = button(label, () => change(key), "", key);
    const number = {
      duty:incoming().length,
      findings: stage.patrol.issues.filter(i=>!i.closed).length,
      inbox: stage.flow.inbox.filter(inboxUnread).length,
      alerts: alerts.filter(notTaken).length,
      incidents: [...stage.cases,...patrolTicketSummary()].filter(mine).length,
      approvals: approvals.filter((a) => toExecute(a) || ownReview(a)).length,
    }[key];
    if (number) b.append(node("span", "navCount", number));
    b.setAttribute("aria-current", view === key);
    nav.append(b);
  }
  const active = nav.querySelector("[aria-current=true]");
  if (active && nav.scrollWidth > nav.clientWidth) nav.scrollLeft = active.offsetLeft - nav.offsetLeft - 12;
  $("identity").textContent = me.user_id;
  $("avatar").textContent = me.user_id[0].toUpperCase();
  $("org").textContent = me.org_id;
  $("subtitle").textContent = {
    desk: "先处理紧急事项，再核对本班巡视与未结工单。",
    duty:"仅本人交接记录，保留最近 30 条。签收不改变权限和已批准的排班。",
    remote: "选择设备，按步骤完成只读巡检。维护和故障处置单独申请。",
    inbox: "最近 200 条站内通知，未读优先。阅读消息不会接手告警",
    patrol: "选取设备，按模板检查已上报的数据。不会对设备下发操作。",
    plans: "按北京时间或固定间隔执行，保留创建时的设备清单与模板版本",
    templates: "设置检查项和阈值。调整模板只影响后续新任务。",
    reports: "按执行时的设备、部署和模板查看原始结果与导出报告",
    findings: "复查异常，跟踪未结事项及最近 30 天的结单",
    probes: "查看 Agent 实际上报的服务健康和本机探针计划",
    routes: "配置站内告警、企业微信、钉钉和邮件，跟踪投递结果",
    incidents: "接手告警，申请处置并核实恢复证据",
    repairs: "按设备管理审批后执行的动作，核对服务授权与迁移进度",
    tasks: "按设备跟踪实施、验收依据和回退结果",
    organizations: "切换已授权的组织，查看当前组织的成员与登录策略",
    users: "创建账号后申请角色，审批通过并执行后用户才能登录",
    versions: "上传已签名的发布包，验签通过后可用于灰度发布",
    installers: "按平台管理首装版本，切换默认版本只影响新签发的激活码",
    devices: "按连接、数据新鲜度与业务健康定位问题",
    releases: "自动升级先验收试点，失败自动回退并暂停后续批次",
    rules: "自定义规则使用连续、完整的 30 秒窗口，历史补传不参与判定",
    shifts: "按设备组安排主值、备班和负责人，时间以本地时区显示",
    audit: auditFilter ? "按指定时间和条件查询已授权操作" : "最近 24 小时的操作记录，按审计权限显示",
    alerts: "确认接手后，故障状态仍由监控数据更新",
    windows: "只暂停选定规则的通知，保留完整告警记录",
    approvals: "申请、独立复核与执行记录",
    bindings: "查看组织、设备组和单台设备的授权范围",
    groups: "按组分配设备和查看权限",
  }[view];
  const actions = $("actions");
  actions.replaceChildren(button("刷新", () => refresh(), "", "refresh"));
  if (view==="remote") {
    actions.append(button("主机权限",()=>hostPermissions(),"link"));
    actions.append(button("在线会话 · "+(workRooms?.items.filter(r=>r.online).length||0)+(workRooms?.host_pending?.length?" · 待核验 "+workRooms.host_pending.length:""),liveRooms,"","link"));
    if(devices.some(remoteReady)) actions.append(button("新建维护计划",pickPlan,"","plus"));
  }
  if (view === "devices" && groups.some((g) => can("device_admin", g)))
    actions.append(button("登记设备", register, "primary", "plus"));
  if (view === "devices" && !groupChoices().length && orgRole("device_admin"))
    actions.append(button("新建分组", createGroup, "primary", "plus"));
  if (view === "groups" && orgRole("device_admin"))
    actions.append(button("新建分组", createGroup, "primary", "plus"));
  if (view === "bindings") actions.append(button("申请授权", grant, "primary", "plus"));
  if (view === "windows" && targets().length)
    actions.append(button("申请维护", () => maintenance(), "primary", "plus"));
  accessButtons(actions);
  adminButtons(actions);
  stageButtons(actions);
  organizationButtons(actions);
  dutyHome();
  patrolButtons(actions);
  messageButtons(actions);
  if(view==="remote"&&device(focusAsset)&&runnable(device(focusAsset)))actions.append(button("日常巡视",()=>patrolForm([device(focusAsset)]),""));
  if(view==="duty"&&!onDuty()&&devices.some(dutyEligible)&&incoming().length)actions.append(button("独立接班",()=>dutyStart(),""));
  if (view === "desk") {
    actions.append(button("设备台账", () => change("devices"), "", "devices"));
    if (groupChoices().length) actions.append(button("登记设备", register, "primary", "plus"));
    if (!$("journey").children.length&&!devices.length) {
      const n = devices.filter((d) => d.link === "online").length;
      $("journey").append(
        pair(
          "在线设备 " + n + " / " + devices.length,
          "需排查 " +
            devices.filter(needsAttention).length +
            " 台　·　未读通知 " +
            stage.flow.inbox.filter(inboxUnread).length +
            " 条",
        ),
        button("服务健康", () => change("probes")),
        button("查看告警", () => change("alerts")),
      );
    }
  }
  stats();
  renderOpsSummary();
  followRequests();
  const tools = $("tools"),
    search = node("label", "search"),
    input = node("input");
  input.type = "search";
  if(view==="reports")input.maxLength=128;
  input.placeholder = view==="reports"?"搜索设备、资产编号、巡视编号或模板":view === "devices" ? "搜索设备、资产、位置或标签" : "搜索" + titles[view];
  input.setAttribute("aria-label", input.placeholder);
  input.value = query;
  input.oninput = () => {
    query = input.value;
    if(view==="reports")queueReportSearch();
    page = 0;
    draw();
  };
  search.append(icon("search"), input);
  tools.replaceChildren(search);
  if (view === "releases") releaseTabs(tools);
  if(view==="routes") messageTabs(tools);
  if (selectedResult) tools.append(node("span", "badge", selectedResult.label));
  if (view === "approvals" && approvalSource)
    tools.append(button("来自" + titles[approvalSource] + " · 显示全部来源", () => {
      approvalSource = "";
      page = 0;
      render();
    }, "step active"));
  if (view === "devices" || view==="patrol") {
    tools.append(
      filter(
        "全部分组",
        groups.map((g) => [g.group_id, g.name]),
        (v) => (group = v),
        group,
      ),
      filter("全部状态", view==="patrol"?patrolFilters:filters.devices, (v) => (status = v), status),
    );
    tools.lastChild.id = "stateFilter";
  }
  const reset = button(
    "清除筛选",
    () => {
      change(view);
      $("tools").querySelector("input").focus();
    },
    "link reset",
  );
  reset.id = "reset";
  const stamp = node(
    "span",
    "muted right",
    "更新于 " + lastSync.toLocaleTimeString("zh-CN", { hour12: false }),
  );
  stamp.id = "stamp";
  tools.append(reset, stamp);
  patrolChoices(tools);
  shortcuts();
  draw();
}
function draw() {
  markFilters();
  const rows = [];
  let columns = [];
  const add = (...cells) => rows.push(cells);
  const matches = (...fields) => fields.join(" ").toLowerCase().includes(query.trim().toLowerCase());
  if(view==="duty")columns=dutyRows(add,matches);
  else if (patrolViews.includes(view)) columns=patrolRows(add,matches);
  else if (["desk", "inbox", "incidents", "tasks", "probes", "routes", "repairs"].includes(view))
    columns = workflowRows(add, matches);
  else if (view === "organizations") columns = organizationRows(add, matches);
  else if (["users", "versions", "installers"].includes(view)) columns = adminRows(add, matches);
  else if (["rules", "shifts", "releases", "audit"].includes(view)) columns = stageRows(add, matches);
  else if (view === "remote") columns = remoteRows(add, matches);
  else if (view === "devices") {
    columns = ["设备 / 资产编号", "分组 / 平台", "管理状态", "连接", "数据", "业务健康", "操作"];
    for (const d of devices) {
      if (
        (group && d.group_id !== group) ||
        !fits(d) ||
        !matches(
          d.name,
          d.device_id,
          d.asset_code,
          d.site,
          ...(d.tags || []),
          d.owner_id,
          labels[d.target],
          d.agent_version,
          groupName(d.group_id),
        )
      )
        continue;
      const cell = pair(d.name, d.asset_code);
      if (d.site || d.tags?.length)
        cell.append(node("small", "", [d.site, ...(d.tags || [])].filter(Boolean).join(" · ")));
      const link = node("div");
      link.append(badge(d.link));
      if (d.heartbeat_at) {
        const at = node(
          "small",
          "when",
          new Date(d.heartbeat_at).toLocaleString("zh-CN", {
            month: "numeric",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            hour12: false,
          }),
        );
        at.title = "最近心跳 " + time(d.heartbeat_at);
        link.append(at);
      }
      const freshness = node("div");
      freshness.append(badge(d.freshness));
      if (d.degraded) freshness.append(node("small", "error", "采集降级"));
      const setup = d.state === "pending" && can("device_admin", d);
      add(
        cell,
        pair(groupName(d.group_id), labels[d.target]),
        badge(d.state),
        link,
        freshness,
        badge(d.health),
        row(
          !setup && monitorLink(d),
          runnable(d) && devicePatrol(d),
          remoteShortcut(d),
          !remoteAccess(d) && can("monitoring_admin",d) && guideLink(d),
          button(setup ? "继续接入" : "详情", () => detail(d)),
        ),
      );
    }
  } else if (view === "groups") {
    columns = ["分组名称", "分组 ID", "设备数", "在线数", "操作"];
    for (const g of groups.filter((g) => matches(g.name, g.group_id))) {
      const ds = devices.filter((d) => d.group_id === g.group_id);
      add(
        g.name,
        g.group_id,
        ds.length,
        ds.filter((d) => d.link === "online").length,
        row(groupActions(g),ds.some(runnable)&&button("巡视分组",()=>patrolForm(ds.filter(runnable)))),
      );
    }
  } else if (view === "alerts") {
    columns = ["告警 / 设备", "触发时间", "状态", "接手人", "通知", "操作"];
    for (const a of alerts) {
      const d = device(a.device_id),
        title = (a.dimension ? a.dimension + " · " : "") + (labels[a.rule_id] || a.rule_id);
      if (!fits(a) || !matches(title, d?.name, d?.asset_code, a.device_id, a.alert_id, a.rule_id, a.ack_by)) continue;
      add(
        pair(title, d?.name || a.device_id),
        time(a.fired_at),
        badge(a.state),
        a.ack_by || "—",
        a.notification ? badge(a.notification.status) : "—",
        row(
          d && monitorLink(d),
          button("时间线", () => timeline(a)),
          a.state === "firing" && !a.ack_by && can("operator", d) && button("接手建单", () => ack(a)),
          incidentFor(a.alert_id) && button("工单", () => caseDetail(incidentFor(a.alert_id))),
        ),
      );
    }
  } else if (view === "windows") {
    columns = ["设备 / 原因", "规则", "起止时间", "负责人", "状态", "操作"];
    for (const w of windows) {
      const name = device(w.device_id)?.name || w.device_id;
      if (selectedResult && selectedResult.result_id !== w.window_id) continue;
      if (!matches(name, w.window_id, w.device_id, w.reason, w.owner_id)) continue;
      const ended = w.cancelled_at || Date.parse(w.ends_at) <= Date.now();
      add(
        pair(name, w.reason),
        w.rule_ids.map((k) => labels[k] || k).join("、"),
        pair(time(w.starts_at), time(w.ends_at)),
        w.owner_id,
        ended
          ? badge("expired", w.cancelled_at ? "已取消" : "已结束")
          : Date.parse(w.starts_at) > Date.now()
            ? badge("pending", "未开始")
            : badge("active"),
        row(
          approvalLink(w.window_id, "maintenance_window"),
          device(w.device_id) && button("设备详情", () => detail(device(w.device_id))),
          !ended && can("monitoring_admin", device(w.device_id)) && button("提前结束", () => endWindow(w)),
        ),
      );
    }
  } else if (view === "approvals") {
    columns = ["变更 / 工单", "申请人", "审批人", "执行期限", "状态", "操作"];
    for (const a of approvals) {
      if (
        !inApprovalSource(a) || !fits(a) ||
        !matches(
          a.approval_id, a.result_id, a.parameters.user_id, a.parameters.rule_id,
          ...a.targets.map((t) => t.device_id),
          labels[a.action],
          a.ticket,
          a.applicant,
          a.reason,
          a.reviewer,
          ...a.targets.map((t) => device(t.device_id)?.name),
        )
      )
        continue;
      add(
        pair(labels[a.action], a.ticket),
        a.applicant,
        a.first_review ? reviewLabel(a) : a.reviewer || "—",
        time(a.redeem_by),
        badge(a.consumed ? "active" : a.state, approvalState(a)),
        approvalButton(a),
      );
    }
  } else {
    columns = ["用户名", "角色", "范围", "到期时间", "状态", "操作"];
    for (const b of bindings) {
      const scope = b.scope,
        target = scope.group_id
          ? groupName(scope.group_id)
          : scope.device_id
            ? device(scope.device_id)?.name || scope.device_id
            : "全组织";
      if (selectedResult && selectedResult.result_id !== b.binding_id) continue;
      if (!matches(b.binding_id, b.user_id, roles[b.role], target)) continue;
      const state = b.revoked_at
        ? "revoked"
        : Date.parse(b.valid_until) < Date.now()
          ? "expired"
          : Date.parse(b.valid_from) > Date.now()
            ? "pending"
            : "active";
      add(
        b.user_id,
        roles[b.role],
        target,
        time(b.valid_until),
        badge(state, state === "pending" ? "未开始" : ""),
        row(
          approvalLink(b.binding_id, "bind_role"),
          stage.accounts.items.some((p) => p.user_id === b.user_id) &&
            button("用户", () => userDetails(stage.accounts.items.find((p) => p.user_id === b.user_id))),
          ["pending", "active"].includes(state) && b.user_id !== me.user_id && button("撤销", () => revoke(b), "link danger"),
        ),
      );
    }
  }
  const tr = node("tr");
  for (const k of columns) tr.append(node("th", "", k));
  document.querySelector("thead").replaceChildren(tr);
  const body = document.querySelector("tbody");
  body.replaceChildren();
  page = Math.min(page, Math.max(0, Math.ceil(rows.length / 12) - 1));
  for (const r of rows.slice(page * 12, page * 12 + 12)) {
    const tr = node("tr");
    r.forEach((v, i) => {
      const td = node("td");
      td.dataset.label = columns[i];
      td.append(v ?? "—");
      tr.append(td);
    });
    if(view==="devices"||view==="patrol"){
      const title=tr.cells[0].textContent;
      for(const b of tr.querySelectorAll("button"))b.setAttribute("aria-description",title);
    }
    body.append(tr);
  }
  $("empty").hidden = rows.length > 0;
  if(view==="reports"&&query&&reportBusy)$("empty").hidden=true;
  const filtered = !!(query || group || status || approvalSource || selectedResult);
  const empty = $("empty");
  empty.replaceChildren(
    node(
      "strong",
      "",
      filtered
        ? "没有匹配记录"
        : view === "devices"
          ? "暂无可见设备"
          : view === "desk"
            ? "当前没有待办事项"
            : "暂无记录",
    ),
  );
  if (!filtered && $("requests").children.length > 1 && ["rules","windows","shifts","tasks","releases"].includes(view))
    empty.firstChild.textContent = { rules: "尚无已发布的规则", windows: "尚未生成维护窗口", shifts: "尚未生成排班",
      tasks: "尚未生成实施任务", releases: releaseTab === "configs" ? "尚无配置版本" : "尚未创建发布批次" }[view];
  if (view === "devices" && group && !query && !status && groupChoices().some(([id]) => id === group))
    empty.replaceChildren(node("strong", "", groupName(group) + " 暂无设备"), button("在此组登记设备", register, "primary"));
  else if (filtered)
    empty.append(
      node("p", "", "可更换关键词或清除筛选条件。"),
      button("清除全部筛选", () => change(view)),
    );
  else if(view==="routes" && stage.notices.channels && noticeTab!=="internal") {
    empty.firstChild.textContent=noticeTab==="channels"?"还没有外部渠道":"暂无外部投递记录";
    empty.append(node("p","", !stage.notices.ready?"部署人员需先配置独立的通知加密密钥。":noticeTab==="channels"?"新增渠道后先发送测试，确认接收方再启用策略。":"发送测试或启用策略后，最近 100 条投递结果将在这里显示。"));
  }
  else if (view === "devices") {
    if (groupChoices().length)
      empty.append(
        node("p", "", "登记资产后，按接入指引安装 Agent 并完成首次上线。"),
        button("登记第一台设备", register, "primary"),
      );
    else
      empty.append(
        node(
          "p",
          "",
          orgRole("device_admin") ? "请先新建分组，再登记设备。" : "请向管理员核对设备分组与查看权限。",
        ),
      );
  }
  else emptyGuide(empty);
  $("pages").hidden = !rows.length;
  const pages = $("pages");
  pages.replaceChildren(
    node("span", "", "共 " + rows.length + " 条记录"),
    node("span", "right", "第 " + (page + 1) + " 页"),
  );
  if (page > 0)
    pages.append(
      button(
        "上一页",
        () => {
          page--;
          draw();
        },
        "",
      ),
    );
  if ((page + 1) * 12 < rows.length)
    pages.append(
      button(
        "下一页",
        () => {
          page++;
          draw();
        },
        "",
      ),
    );
}
