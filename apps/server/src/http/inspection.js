// Read-only inspection. Derive the next action from fresh, scoped server data.
// A maintenance plan (even with a snapshot action) never establishes inspection access.
const guidedInspection = a => a.action === "remote_session" && !!a.parameters.inspection_level;
const grantFor = (a, d) => a.action === "inspect_grant" && a.parameters.user_id === me.user_id &&
  a.targets[0].device_id === d.device_id && a.targets[0].deployment_id === d.deployment_id;
const ownQualification = d => accessData?.items.find(x => x.user_id === me.user_id &&
  x.device_id === d.device_id && x.deployment_id === d.deployment_id && x.current);
const guideSteps = ["巡检资格", "会话审批", "本人验证", "执行巡检", "结束授权", "审计回放"];

function inspectionSteps(index, completed = []) {
  const list = node("ol", "inspectSteps");
  list.setAttribute("aria-label", "受控巡检进度");
  guideSteps.forEach((name, i) => {
    const done = completed.includes(i);
    const step = node("li", i === index ? "current" : done ? "complete" : "");
    if (i === index) step.setAttribute("aria-current", "step");
    step.append(node("span", "", done ? "✓" : String(i + 1)), name);
    list.append(step);
  });
  return list;
}

function inspectionCard(index, done, title, hint, ...controls) {
  const box = node("section", "inspectGuide");
  box.setAttribute("aria-label", "只读巡检向导");
  const body = node("div", "inspectNext");
  body.append(pair(title, hint), row(...controls));
  box.append(inspectionSteps(index, done), body);
  return box;
}

// Changes focus only. Deep links never grant, join, inspect or revoke.
function focusInspection(d) {
  focusAsset = d.device_id;
  change("remote");
  $("opsSummary").scrollIntoView({block: "nearest"});
}
function guideLink(d) {
  return personalFactor?.available && d?.deployment_id && button("受控巡检（需审批）", () => focusInspection(d));
}
function inspectionGuide(d, current) {
  const access = nomination(d);
  const grant = approvals.find(a => grantFor(a,d) && pendingApproval(a) && Date.parse(a.redeem_by) > workTime());
  const own = ownQualification(d);
  const check = button("刷新状态", refresh);
  const action = (text, fn) => button(text, fn, "primary");
  if (current) {
    if (!guidedInspection(current))
      return inspectionCard(-1, [], "已有其他运维申请", current.ticket + " · " + remoteScope(current) +
        "。请先处理该申请，再发起受控巡检。", button("查看已有申请", () => review(current)));
    if (current.state === "pending")
      return inspectionCard(1, [0], current.first_review ? "等待第二位审批人" : "等待会话审批",
        current.ticket + " · " + planLabel(current.parameters), action("查看巡检申请", () => review(current)), copyApprovalLink(current));
    const room = workRooms?.items.find(r => r.id === current.approval_id);
    return inspectionCard(2, [0,1], room?.online ? "巡检会话在线" : "会话已批准",
      current.ticket + " · " + (room?.online ? "请优先使用原会话。重新进入须验证新动态码。" : "进入工作台后验证本人动态码。"),
      action("进入会话", () => openRemote(current)));
  }
  if (d.state !== "enabled" || !d.deployment_id)
    return inspectionCard(0, [], "等待设备部署", "请在设备台账确认设备已启用并完成部署。", check);
  if (!access || Date.parse(access.valid_until) - workTime() < 15 * 60000 + 1000) {
    if (grant) return inspectionCard(0, [], "等待资格审批", grant.ticket + " · 资格通过后还需单独审批巡检。",
      action("查看资格申请", () => review(grant)), copyApprovalLink(grant));
    if (!accessData) return inspectionCard(0, [], "需要巡检资格",
      "请将账号 " + me.user_id + " 和资产编号 " + d.asset_code + " 告知安全管理员，由其在「用户管理 → 巡检资格」发起申请。", check);
    return inspectionCard(0, [], access ? "资格即将到期" : "申请本设备的只读巡检资格",
      "账号 " + me.user_id + " · " + d.asset_code + "。资格和每次会话分别审批，仅读取 Agent 上报的快照。",
      action(own ? "续期巡检资格" : "申请巡检资格", () => grantInspection(own, d)));
  }
  if (!personalFactor.enabled) return inspectionCard(1, [0], "先绑定个人验证器",
    "申请会话前须绑定本人动态码。绑定成功后回到本设备继续。", action("绑定巡检动态码", bindPersonal));
  if (!inspectionReady(d)) return inspectionCard(1, [0], "等待设备就绪", inspectionHint(d), check);
  return inspectionCard(1, [0], "申请本次只读巡检", "资格至 " + time(access.valid_until) +
    " · 基础巡检需 1 人审批，进入后最长 15 分钟。", action("申请受控巡检", () => requestInspection(d)));
}

// Keep the applicant's waiting sheet in sync without closing an approval form
// or advancing past an explicit user decision. Only poll the selected request.
function followInspection(a) {
  if (a.applicant !== me.user_id || !pendingApproval(a) || !(guidedInspection(a) || a.action === "inspect_grant")) return;
  const dialog = $("sheet"), form = $("edit").onsubmit, token = csrf;
  const same = () => me && csrf === token && dialog.open && form === $("edit").onsubmit;
  async function poll() {
    if (!same()) return;
    if (!document.hidden) {
      try {
        const next = await api("/approvals/" + a.approval_id);
        if (!same()) return;
        if (next.version !== a.version || next.state !== a.state) {
          await refresh();
          if (same() && !unavailable) trackedRequest(a)();
          return;
        }
      } catch {
        if (same()) $("sheetError").textContent = "暂时无法更新审批状态，请点击刷新进度。";
        return;
      }
    }
    if (same()) setTimeout(poll, 5000);
  }
  setTimeout(poll, 5000);
}

function inspectionProgress(s, d, live, doIt) {
  const a = s.data.session, own = a.applicant === me.user_id;
  const last = s.data.events.findLast(e => e.details.kind === "inspect");
  const done = [0];
  if (a.reviewer && a.state !== "denied") done.push(1);
  if (issued(s,"join")) done.push(2);
  if (last) done.push(3);
  const play = button("查看审计回放", () => launchStation(a,"audit"), "primary");
  if (a.state !== "approved" || s.expired) {
    if (a.state === "pending") return inspectionCard(1, done, "等待会话审批", nextStep(a), approvalButton(a));
    if (a.reviewer && a.state !== "denied") done.push(4);
    return inspectionCard(5, done, "本次巡检" + (s.expired ? "已过期" : approvalState(a)),
      issued(s,"inspection_closed") ? "本次巡检权限已撤销，记录可按顺序回放。" : "不能继续操作，可查看已有记录。",
      play, button("返回设备", () => focusInspection(d)));
  }
  if (!own) return inspectionCard(-1, done, "监管视图", "只有申请人本人可以验证和执行巡检。");
  if (!live) {
    const foreign = s.running && !s.room?.mine;
    const ready = !s.waiting && !foreign && inspectionReady(d);
    const hint = foreign ? messages.room_busy : s.waiting ? "执行时间尚未开始。" : !ready ? inspectionHint(d) :
      "使用本人验证器的新动态码。验证完成后可读取巡检快照。";
    return inspectionCard(2, done, "验证本人身份", hint, ready && doIt(s.room ? "重新进入" : "开始会话", "join"));
  }
  if (!last) return inspectionCard(3, done, "已通过本人验证", "仅读取 Agent 最近上报的快照，不会变更设备。",
    doIt("执行巡检","inspect"));
  const x = ownQualification(d);
  return inspectionCard(4, done, "快照 #" + last.details.result.snapshot + " 已记录",
    x ? "结束本次授权可保留资格。撤销资格会同时终止本次会话和待审续期。" : "结束本次授权后，仍可查看审计回放。",
    endRemote(a), x && button("撤销巡检资格", () => removeInspection(x,d,s), "danger"),
    doIt("重新巡检","inspect","link"));
}
