// Keep each handoff tied to an approval ID. Ticket numbers may be reused.
const approvalViews = {
  remote_session: ["remote"],
  inspect_grant: ["remote", "users", "bindings"],
  maintenance_window: ["windows"],
  schedule: ["shifts", "routes"],
  rule_change: ["rules"],
  bind_role: ["bindings", "users"],
  rollout: ["releases", "tasks", "versions"],
  move_group: ["devices", "groups"],
  rotate: ["devices"],
  remediation: ["incidents", "alerts"],
};
const isAutomatic = (a) => a.action === "rollout" && a.parameters.automatic;
function approvalState(a) {
  if(a.state==="pending" && a.first_review)return "待复核";
  if(a.parameters?.host && a.state==="approved")return "关联已批准";
  if((a.parameters?.host || a.parameters?.host_access) && a.state==="revoked" && a.reviewer)return "平台授权已结束";
  if (a.action === "remote_session" && a.state === "approved") return "已授权";
  if (a.action === "remote_session" && a.state === "revoked") return a.reviewer ? "已结束" : "已撤回";
  if (a.consumed)
    return { rollout: "已创建批次", remediation: "已开始处置", rotate: "已提交轮换" }[a.action] || "已执行";
  if (a.state === "approved") return isAutomatic(a) ? "待核对批次" : "待执行";
  return a.state === "pending" ? "待审批" : labels[a.state];
}
function nextStep(a) {
  if (a.action === "inspect_grant") {
    if (a.consumed) return "资格审批已执行。当前资格以设备上的有效记录为准，每次会话仍需独立审批。";
    return a.state === "pending" ? "仅允许申请当前部署的只读巡检。由独立人员复核，批准后自动生效。" : "此申请已结束，请返回巡检向导核对当前资格。";
  }
  if(a.action==="mfa_recovery")return a.consumed?"旧验证器及登录会话已失效，使用新动态码登录。":"切勿索取密码或验证码。请通过组织已登记的独立联系方式与本人核对申请编号。两人通过后才替换绑定并清除旧会话。";
  if (a.action === "remote_session") {
    if(a.first_review && a.state==="pending")return "初审已通过。还需另一位独立审批人复核。";
    if (guidedInspection(a)) {
      if (a.state === "pending") return "请核对设备、范围和申请人。批准后须由申请人验证个人动态码。";
      if (a.state === "approved") return "审批已通过。由申请人进入会话并验证新的动态码，再执行巡检。";
      return "本次申请已结束。可回放记录或返回巡检向导重新申请。";
    }
    if (a.parameters.host_access) return a.state === "approved" ? "申请人须在独立网关验证个人 MFA，录像开启后才允许交接。" :
      a.state === "pending" ? "请核对设备部署、受限角色和申请人身份。" : "平台已停止授权，请在在线会话核对网关断开与录像归档回执。";
    if(a.parameters.host)return "本申请仅用于关联审计。平台不会签发主机权限，外部登录和撤权请在 Teleport 中核验。";
    if (a.state === "pending") return "等待独立审批。批准后限申请人使用，截止时间固定。不会自动停服。";
    if (a.state === "approved") return "会话已授权。结束授权会立即阻止新诊断，已提交的工单仍需独立处理。";
    return "本次授权已失效。可回放已有记录，继续诊断需重新申请。";
  }
  const own = a.applicant === me.user_id;
  if (a.consumed) {
    if (a.action === "bind_role" && !canView("bindings"))
      return "授权已执行。请由安全管理员核对授权时间和用户状态。";
    if (a.action === "rollout" && !canView("releases"))
      return "已创建批次。请将申请编号交给发布管理员，在升级与回退或实施任务中搜索该编号核对验收进度。";
    if (!a.result_id && ["maintenance_window", "bind_role", "schedule", "rule_change"].includes(a.action))
      return "旧记录缺少结果编号，请根据申请参数核对对应页面。";
    return (
      {
        remediation: "请在工单中跟踪处置结果和恢复证据。",
        rollout: "请在发布批次核对每台设备的实施与验收结果。",
        rotate: "请核对 Broker 确认和新证书状态。",
        bind_role: "请核对授权生效时间及用户激活状态。",
        maintenance_window: "请核对窗口时间和抑制规则。窗口只暂停通知。",
      }[a.action] || "变更已执行，可核对关联记录。"
    );
  }
  if (a.state === "pending") {
    if(a.action==="remediation" && a.parameters.automatic) return "批准后 Agent 将自动领取一次，请核对设备、服务和动作。";
    if (ownReview(a)) return "请核对变更范围。审批意见将对申请人可见。";
    if (!own) return "授权对象不能审批自己的授权，请由其他审批人复核。";
    if (isAutomatic(a)) return "等待独立审批。批准后自动创建批次，无需再次执行。";
    return (
      "等待独立审批。批准后，请在执行期限内" + (a.action === "remediation" ? "开始处置。" : "执行变更。")
    );
  }
  if (a.state === "approved") {
    if (isAutomatic(a)) return "尚未确认批次。请刷新进度，勿重复提交。";
    return (
      (own ? "请" : "请申请人 " + a.applicant + " ") +
      "在执行期限内" +
      (a.action === "remediation" ? "开始处置。" : "执行变更。")
    );
  }
  if (own && staleRollout(a)) return "原设备部署或版本已变化，本次申请未执行。请核对当前批次和设备，重新规划时需重新选择版本和范围。";
  return own ? "本次申请未执行。如需继续，请核对原申请并重新提交。" : "本次申请已结束，未执行变更。";
}
function approvalButton(a) {
  return button(toExecute(a) ? "执行" : ownReview(a) ? "审批" : "查看", () => review(a));
}
function followRequests() {
  const box = $("requests");
  box.replaceChildren();
  const related = approvals.filter((a) => approvalViews[a.action]?.includes(view));
  if (!related.length) return;
  const active = related.filter((a) => !a.consumed && ["pending", "approved"].includes(a.state));
  const head = row(
    node("strong", "", "相关申请"),
    node("small", "", "进行中 " + active.length + " 条"),
    button("全部申请 " + related.length, () => change("approvals", "", "", { source: view }), "link right"),
  );
  box.append(head);
  const newest = related[0];
  const needsReview =
    !newest.consumed &&
    ["denied", "expired", "revoked"].includes(newest.state) &&
    newest.applicant === me.user_id;
  const visible = needsReview ? [newest, ...active] : active;
  for (const a of visible.slice(0, 3)) {
    const target = device(a.targets[0]?.device_id)?.name || a.parameters.user_id || a.parameters.rule_id;
    box.append(
      row(
        pair(
          a.ticket + " · " + labels[a.action],
          [target, "申请人 " + a.applicant].filter(Boolean).join(" · "),
        ),
        node(
          "small",
          "right",
          a === newest && needsReview ? (staleRollout(a) ? "需重新规划" : "可核对后重新申请") : "截止 " + time(a.redeem_by),
        ),
        badge(a.state, approvalState(a)),
        approvalButton(a),
      ),
    );
  }
}
function trackedRequest(a) {
  const id = a.approval_id;
  return () => {
    const current = taskFor(id);
    if (!current) {
      $("sheet").close();
      return show("当前账号无法查看该申请，请核对权限。", true);
    }
    review(current);
  };
}
function resultButton(a) {
  if (a.action === "inspect_grant" && a.state !== "pending") {
    const d = device(a.targets[0].device_id);
    if (d && a.parameters.user_id === me.user_id && canView("remote")) {
      const ready = nomination(d) && !remoteSessions(d).some(remoteOwn) && inspectionReady(d);
      if (ready && Date.parse(nomination(d).valid_until) - workTime() >= 15 * 60000 + 1000)
        return button(personalFactor.enabled ? "申请受控巡检" : "绑定巡检动态码", () => {
          focusInspection(d);
          requestInspection(d);
        }, "primary");
      return button("返回巡检向导", () => focusInspection(d), "primary");
    }
    return accessData && button("核对巡检资格", accessDesk);
  }
  if (a.action === "remote_session" && a.state !== "pending" && remoteAccess(device(a.targets[0].device_id)))
    return button(a.state === "approved" ? (guidedInspection(a) && a.applicant !== me.user_id ? "查看会话" : "进入会话") : "审计回放", () => openRemote(a, a.state === "approved" ? "terminal" : "audit"), "primary");
  const id = a.result_id,
    p = a.parameters;
  if (a.action === "remediation") {
    const c = caseById(p.incident_id);
    return c && button("查看工单", () => caseDetail(c));
  }
  if (!a.consumed) return;
  if (a.action === "rollout") {
    const b = stage.batches.find((x) => x.approval_id === a.approval_id);
    return b && button("查看批次", () => batchDetail(b), "primary");
  }
  if (["move_group", "rotate"].includes(a.action)) {
    const d = device(a.targets[0].device_id);
    return d && button("核对设备", () => detail(d));
  }
  const [key] = approvalViews[a.action] || [];
  if (!key || !canView(key)) return;
  if (!id) {
    const search = {maintenance_window: a.targets[0]?.device_id, bind_role: p.user_id, rule_change: p.rule_id,
      schedule: p.user_id}[a.action];
    return button("核对" + titles[key], () => change(key, "", search || ""));
  }
  const version = a.action === "rule_change" ? p.expected_version + 1 : null;
  return button("查看" + titles[key], () => focusResult(key, id, "工单 " + a.ticket, version), "primary");
}
function focusResult(key, id, label, version = null) {
  change(key, "", "", { result: { result_id: id, version, label } });
}
function approvalLink(id, action, version) {
  const a = approvals.find(
    (a) =>
      a.action === action &&
      a.consumed &&
      a.result_id === id &&
      (!version || a.parameters.expected_version + 1 === version),
  );
  return a && button("审批记录", () => review(a));
}
function refreshRecord(label, fn) {
  return button(label, async () => {
    const current = $("edit").onsubmit;
    await refresh();
    if (me && !unavailable && $("sheet").open && current === $("edit").onsubmit) return fn();
  });
}
function groupActions(g) {
  const open = () => {
    group = g.group_id;
    query = status = approvalSource = "";
    view = "devices";
    selectedResult = null;
    saveRoute();
    page = 0;
    show();
    render();
  };
  return row(
    button("查看设备", open),
    can("device_admin", g) &&
      button("登记设备", () => {
        open();
        register();
      }),
    can("monitoring_admin", g) && button("通知设置", () => change("routes", "", g.group_id)),
  );
}
function emptyGuide(empty) {
  const tips = {
    incidents: ["接手活动告警后会自动创建工单。", "alerts", "查看告警"],
    alerts: ["当前没有可见的告警记录，可核对探针与实际采样。", "probes", "查看服务健康"],
    inbox: ["站内通知按值班安排和备用接收人发送。", "alerts", "查看告警"],
    windows: [
      targets().length
        ? "申请须经独立审批并执行后才会生成窗口。"
        : "申请维护需要已启用的设备和对应监控管理权限。",
      "devices",
      "查看设备",
    ],
    rules: ["此处仅列自定义规则。规则申请经审批并执行后才会生效。", "alerts", "查看告警"],
    shifts: ["请先确认值班人员具备对应分组的运维权限。申请经审批并执行后生成排班。", "routes", "通知设置"],
    tasks: ["发布批次创建后，可在这里按设备跟踪验收。", "releases", "查看发布批次"],
    releases: [
      releaseTab === "configs"
        ? "新建配置版本后可在发布申请中选择。"
        : "自动发布需要已签名版本、更新组件和维护窗口。",
      "versions",
      "查看 Agent 版本",
    ],
    routes: ["需要可管理的设备组才能设置通知。", "groups", "查看设备分组"],
    probes: ["启用设备后，可核对服务采样与探针计划。", "devices", "查看设备"],
    approvals: ["待审批和已处理的申请都会保留在这里。", "desk", "返回工作台"],
    bindings: ["请先添加用户，再为其申请所需范围的角色。", "users", "查看用户"],
  };
  const tip = tips[view];
  if (!tip) return;
  empty.append(node("p", "", tip[0]));
  if (canView(tip[1])) empty.append(button(tip[2], () => change(tip[1])));
}

// Only route names and explicit approval links travel in the fragment.
// Search terms, invitation codes, tokens and form values stay out of URLs.
function routeName() {
  if (view === "remote" && focusAsset) return "inspect/" + encodeURIComponent(focusAsset);
  return view === "releases" && releaseTab === "configs" ? "releases/configs" : view;
}
function saveRoute() {
  const hash = "#" + routeName();
  if (location.hash !== hash) history.pushState(null, "", hash);
}
async function loadRoute() {
  const key = location.hash.slice(1);
  const noticeLink=/^(alerts|incidents|duty)\/([a-zA-Z0-9_-]{1,64})$/.exec(key);
  const issue=/^findings\/([a-zA-Z0-9_-]{1,64})$/.exec(key);
  const approval = /^approvals\/([A-Za-z0-9_-]{1,64})$/.exec(key);
  stopStation(true);
  const inspect = /^inspect\/([A-Za-z0-9_-]{1,64})$/.exec(key);
  if (inspect) focusAsset = inspect[1];
  const bench = /^remote\/([A-Za-z0-9_-]{1,64})$/.exec(key);
  const config = key === "releases/configs";
  $("sheet").close();
  view = noticeLink?noticeLink[1]:issue?"findings":bench || inspect ? "remote" : approval ? "approvals" : config ? "releases" : Object.hasOwn(titles, key) ? key : "desk";
  releaseTab = config ? "configs" : "batches";
  query = group = approvalSource = status = "";
  selectedResult = null;
  page = 0;
  await refresh();
  if(noticeLink&&me&&!unavailable&&location.hash.slice(1)===key&&view===noticeLink[1]){
    const id=noticeLink[2];
    try{
      if(view==="alerts"){
        const alert=alerts.find(a=>a.alert_id===id);
        if(alert)return await timeline(alert);
      }
      if(view==="incidents"&&caseById(id))return caseDetail(caseById(id));
      if(view==="duty"){
        const shift=stage.board.shifts.find(s=>s.id===id&&!s.restricted);
        if(shift)return dutyReport(shift);
      }
      show("当前列表中没有此事项。请核对登录组织、权限及最新办理状态。",true);
    }catch(e){show(e.message,true);}
    return;
  }
  if(issue&&me&&!unavailable&&location.hash.slice(1)===key){try{await openIssue(issue[1]);}catch(e){show(e.message,true);}return;}
  if (bench && me && !unavailable && location.hash.slice(1)===key){
    const a=taskFor(bench[1]);
    if (a?.parameters?.purpose==="workbench") return launchStation(a,"plan");
    return show("无权查看此会话。",true);
  }
  if (!me || unavailable || !approval || location.hash.slice(1) !== key || view !== "approvals") return;
  const item = taskFor(approval[1]);
  if (!item) return show("找不到该申请或当前账号无权查看。请检查登录组织和申请链接。", true);
  review(item);
}
function copyApprovalLink(a) {
  const feedback = node("small");
  feedback.setAttribute("role", "status");
  const link = new URL("/console#approvals/" + a.approval_id, location.origin).href;
  return row(
    button("复制申请链接", async () => {
      try {
        await navigator.clipboard.writeText(link);
        feedback.textContent = "已复制。接收人须登录且有查看权限。";
      } catch {
        feedback.textContent = "请手动复制链接";
        feedback.append(node("code", "", link));
      }
    }),
    feedback,
  );
}
