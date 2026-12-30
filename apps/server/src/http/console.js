function facts(entries) {
  const dl = node("dl");
  for (const [label, value] of entries) {
    dl.append(node("dt", "", label), node("dd", "", value ?? "—"));
  }
  return dl;
}
function field(label, name, initial = "", choices = null, type = "text") {
  const group = node("label", "", label),
    input = node(choices ? "select" : "input");
  input.name = name;
  input.required = true;
  if (choices) for (const [value, title] of choices) input.add(new Option(title, value));
  else {
    input.type = type;
    input.maxLength = 512;
  }
  if (initial !== "") input.value = initial;
  group.append(input);
  return group;
}
let afterSync = null, lastTrigger=null, sheetReturn=null;
$("app").addEventListener("click",e=>{lastTrigger=e.target.closest("button,a");},true);
$("sheet").addEventListener("close",()=>{
  if($("sheet").open)return;
  for(const input of $("sheet").querySelectorAll("[data-sensitive]"))input.value="";
  const el=sheetReturn;
  sheetReturn=lastTrigger=null;
  requestAnimationFrame(()=>{
    if($("sheet").open||!me||$("app").inert||document.activeElement!==document.body)return;
    (el?.isConnected?el:$("actions").querySelector("button"))?.focus({preventScroll:true});
  });
});
// Only explicitly marked actions belong in the footer. Keep per-record actions
// next to the record they affect, especially on multi-device pages.
function sheetActions(...controls) {
  const actions = row(...controls);
  actions.classList.add("sheetActions");
  return actions;
}
function sheet(title, contents, entries = [], symbol = view) {
  if(!$("sheet").open&&!sheetReturn)sheetReturn=lastTrigger||document.activeElement;
  $("caption").textContent = title;
  $("caption").title = title;
  const body = node("div");
  body.id = "sheetBody";
  body.tabIndex = -1;
  const pinned = [], notes = [];
  for (const part of contents.filter(Boolean)) {
    if (part.classList?.contains("sheetActions")) {
      for (const child of [...part.children]) {
        if (child.matches("button, a")) pinned.push(child);
        else body.append(child);
      }
    } else if (part.classList?.contains("decisionNote")) notes.push(part);
    else body.append(part);
  }
  $("sheetIcon").replaceChildren(icon(paths[symbol] ? symbol : "approvals"));
  $("fields").replaceChildren(body, ...notes);
  $("sheet").classList.toggle("wide", !!body.querySelector("dl, .caseTrail") || body.children.length > 6);
  $("sheetError").textContent = "";
  const form = $("edit"),
    bar = $("submitbar");
  bar.replaceChildren(...pinned);
  if (entries.length && !pinned.length) {
    bar.append(button("取消", () => $("sheet").close(), "cancelSheet"));
  }
  const actions = new Map();
  for (const [label, fn, cls = "primary"] of entries) {
    const b = node("button", cls, label);
    b.type = "submit";
    bar.append(b);
    actions.set(b, fn);
  }
  let sending = false,
    prior,
    key;
  form.onkeydown = (event) => {
    // Enter in a text field must never choose a decision or a destructive action implicitly.
    if (
      event.key === "Enter" &&
      event.target.matches("input") &&
      (actions.size > 1 || bar.querySelector(".danger"))
    )
      event.preventDefault();
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fn = actions.get(e.submitter);
    if (!fn || sending) return;
    const data = Object.fromEntries(new FormData(form)),
      intent = data.code || data.password || data.url ? crypto.randomUUID() : JSON.stringify([e.submitter.textContent, data]);
    if (intent !== prior) {
      key = crypto.randomUUID();
      prior = intent;
    }
    sending = true;
    for (const b of actions.keys()) b.disabled = true;
    try {
      const session = csrf, submit = form.onsubmit;
      const msg = await fn(data, key);
      if (!me || session !== csrf) return;
      if (submit !== form.onsubmit) return;
      $("sheet").close();
      // A committed write must never be replayed just because the subsequent read failed.
      $("app").inert = true;
      afterSync = typeof msg === "function" ? msg : () => show(typeof msg === "string" ? msg : "操作已完成。");
      await refresh();
    } catch (e) {
      if ($("sheet").open) {
        $("sheetError").textContent = e.message;
        if ([409, 412].includes(e.status))
          $("sheetError").append(button("关闭表单并刷新", () => {
            $("sheet").close();
            return refresh();
          }));
      } else show(e.message, true);
    } finally {
      sending = false;
      for (const b of actions.keys()) b.disabled = false;
    }
  };
  if (!$("sheet").open) $("sheet").showModal();
  const input = body.querySelector("input:not([disabled]):not([type=hidden]),select:not([disabled])");
  const visible = input && input.getBoundingClientRect().bottom <= body.getBoundingClientRect().bottom;
  const focus = visible && !matchMedia("(pointer: coarse)").matches ? input : $("close");
  focus.focus({ preventScroll: true });
  body.scrollTop = 0;
}
$("close").onclick = () => $("sheet").close();
const devPath = (d) => "/devices/" + encodeURIComponent(d.device_id);
const groupChoices = () => groups.filter((g) => can("device_admin", g)).map((g) => [g.group_id, g.name]);
const targets = () =>
  devices
    .filter((d) => d.state === "enabled" && can("monitoring_admin", d))
    .map((d) => [d.device_id, d.name + " · " + d.asset_code]);
const reason = () => field("原因", "reason");
const ticket = () => field("工单号", "ticket");
const dateInput = (label, name, delta) => {
  const date = new Date(Date.now() + delta * 60000);
  return field(
    label,
    name,
    new Date(date - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16),
    null,
    "datetime-local",
  );
};
const iso = (value) => new Date(value).toISOString();
// Keep generated deadlines stable if a network error requires resubmission.
let lastApplication;
function deadlines(key, action) {
  if (lastApplication?.key !== key) lastApplication = { key, start: Date.now() };
  if (action === "remote_session") {
    const end = iso(lastApplication.start + 15 * 60000);
    return {redeem_by: end, authorized_until: end};
  }
  return {
    redeem_by: iso(lastApplication.start + 3600000),
    authorized_until: iso(lastApplication.start + 8 * 86400000 - 60000),
  };
}
function deviceFields(d) {
  const name = field("设备名称", "name", d?.name || "");
  name.lastChild.maxLength = 128;
  name.lastChild.placeholder = "例如 北区泵站网关";
  const owner = field("负责人 ID", "owner_id", d?.owner_id || me.user_id);
  owner.lastChild.maxLength = 64;
  owner.lastChild.pattern = "[a-zA-Z0-9_\\-]{1,64}";
  owner.lastChild.title = "仅支持英文字母、数字、短横线和下划线";
  const site = optional("安装位置（选填）", "site", d?.site || "");
  site.lastChild.maxLength = 64;
  site.lastChild.placeholder = d?.site ? "留空保留原位置" : "例如 北区机房 A03";
  const tags = optional("标签（选填）", "tags", (d?.tags || []).join("，"));
  tags.lastChild.maxLength = 4128;
  tags.lastChild.placeholder = "多个标签用逗号分隔，最多 32 个";
  return [name, owner, site, tags];
}
function deviceData(data, previous) {
  const body = { ...data };
  for (const key of ["name", "asset_code", "owner_id", "site"]) if (body[key]) body[key] = body[key].trim();
  if (!body.name || body.asset_code === "") throw new Error("名称和资产编号不能只包含空格。");
  if (!body.site) delete body.site;
  if (previous && body.tags === (previous.tags || []).join("，")) delete body.tags;
  else {
    body.tags = [
      ...new Set(
        body.tags
          .split(/[,，]/)
          .map((t) => t.trim())
          .filter(Boolean),
      ),
    ];
    if (body.tags.length > 32 || body.tags.some((t) => Array.from(t).length > 64))
      throw new Error("最多填写 32 个标签，每个标签不超过 64 个字符。");
  }
  return body;
}
function register(target = "") {
  const asset = field("资产编号", "asset_code");
  asset.lastChild.maxLength = 64;
  asset.lastChild.placeholder = "组织内唯一，例如 pump-02";
  const [name, owner, site, tags] = deviceFields();
  const choices = groupChoices();
  const platform = field("系统平台", "target", target, [["", "请选择设备实际平台"], ...systems]);
  const groupField = field("设备组", "group_id", choices.some(([id]) => id === group) ? group : "", choices);
  sheet(
    "登记设备",
    [
      node("p", "muted", "保存后可按实际平台下载安装包并授权接入。请先核对设备的操作系统和架构。"),
      asset,
      name,
      groupField,
      platform,
      owner,
      site,
      tags,
    ],
    [
      [
        "保存并继续接入",
        async (data, key) => {
          const d = await api("/devices", deviceData(data), { key });
          return async () => {
            change("devices", "pending");
            show("已登记 " + d.name + "。可从台账的“继续接入”查看安装步骤。");
            const current = device(d.device_id);
            if (current) await detail(current);
          };
        },
      ],
    ],
  );
}
function downloadSetup(d) {
  const spec = {
    format: "remote-ops-enrollment-v1",
    org_id: me.org_id,
    device_id: d.device_id,
    asset_code: d.asset_code,
    target: d.target,
    epoch: 1,
  };
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(spec, null, 2) + "\n"], { type: "application/json" }),
  );
  const a = node("a");
  a.href = url;
  a.download = "enrollment-" + d.device_id + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function activationGuide(d, setup) {
  const guide = node("section", "guide activate"),
    target = setup.target,
    win = target === "windows_x86_64",
    path = devPath(d),
    url = path + "/activation",
    secret = node("div", "activation-secret"),
    controls = node("div", "row"),
    notice = node("p", "muted"),
    session = csrf;
  let expires = setup.expires_at;
  secret.setAttribute("aria-live", "polite");
  notice.setAttribute("role", "status");
  const download = () => installerDownload(setup, notice);
  const steps=enrollmentSteps(d,setup);
  async function progress() {
    const fresh = await api(path);
    if (!guide.isConnected || !$("sheet").open || session !== csrf) return;
    if (fresh.state !== "pending" || fresh.version !== d.version) {
      clear();
      if (status === "pending" && fresh.state !== "pending") status = "";
      await detail(fresh);
      return;
    }
    const current = await api(url);
    if (expires !== current.expires_at) {
      expires = current.expires_at;
      renderCode();
    }
    notice.textContent = expires ? "等待设备提交激活码。接入后将自动刷新。" : "设备尚未激活。";
  }
  function renderCode(code) {
    secret.replaceChildren();
    controls.replaceChildren();
    if (code) {
      const text = node("code", "grant-code", code.match(/.{8}/g).join("-"));
      secret.append(
        row(
          text,
          button("复制激活码", async () => {
            await navigator.clipboard.writeText(code);
            notice.textContent = "已复制。请通过受控渠道交给该设备的安装人员。";
          }),
        ),
        node("small", "", "仅显示一次，" + time(expires) + " 前有效。关闭后无法再次查看。"),
      );
    } else if (expires) {
      secret.append(node("small", "", "已有激活码，有效至 " + time(expires) + "。重新生成会使旧码失效。"));
    }
    controls.append(
      button(
        expires ? "重新生成" : "生成激活码",
        async () => {
          if (expires && !confirm("重新生成将立即作废旧激活码，确定继续？")) return;
          const grant = await api(
            url,
            { action: "issue", installer_version: setup.version },
            { version: d.version },
          );
          if (!$("sheet").open || !guide.isConnected || session !== csrf) return;
          expires = grant.expires_at;
          renderCode(grant.code);
          notice.textContent = "等待设备激活，安装完成后请核对心跳和指标。";
        },
        "primary",
      ),
    );
    if (expires)
      controls.append(
        button("作废激活码", async () => {
          await api(url, { action: "revoke" }, { version: d.version });
          expires = null;
          renderCode();
          notice.textContent = "已作废。";
        }),
      );
    controls.append(button("检查进度", progress));
  }
  const advanced = node("details");
  advanced.append(
    node("summary", "", "手动接入与校验信息"),
    node("small", "", "安装包 SHA-256 · " + setup.sha256),
    button("下载接入单", () => downloadSetup(d)),
  );
  guide.append(
    steps,node("strong", "", "1 · 安装 Agent"),
    row(button("下载安装包", download, ""), node("span", "", labels[target] + " · v" + setup.version)),
    node(
      "p",
      "",
      win
        ? "解压后以管理员身份运行 install.cmd，按提示输入激活码。"
        : "解压后在设备上运行 sudo bash install.sh，按提示输入激活码。",
    ),
    node("strong", "", "2 · 授权这台设备"),
    node(
      "p",
      "",
      "激活码 15 分钟内有效，仅可使用一次。兑换后自动签发设备证书并启用监控。证书到期前 30 天开始自动轮换。",
    ),
    controls,
    secret,
    notice,
    advanced,
  );
  renderCode();
  const timer = setInterval(async () => {
    if (!guide.isConnected || !$("sheet").open || session !== csrf) return clear();
    if (!expires || document.hidden) return;
    if (Date.parse(expires) <= Date.now()) {
      expires = null;
      renderCode();
    }
    try {
      await progress();
    } catch (e) {
      notice.textContent = e.message;
    }
  }, 8000);
  function clear() {
    clearInterval(timer);
    secret.replaceChildren();
    $("sheet").removeEventListener("close", clear);
  }
  $("sheet").addEventListener("close", clear);
  return guide;
}
function setupGuide(d, certs) {
  const guide = node("section", "guide");
  const first = certs.find((c) => c.epoch === 1);
  const ready =
    first?.state === "staged" && first.broker_confirmed_at && Date.parse(first.expires_at) > Date.now();
  guide.append(
    node(
      "strong",
      "",
      ready ? "第 3 步 · 核对后启用" : first ? "预置凭据需要核查" : "第 2 步 · 交给部署人员",
    ),
  );
  if (first && !ready) guide.append(node("p", "", "请核实证书有效期和 Broker 授权，不要重复预置。"));
  else if (ready)
    guide.append(node("p", "", "请确认设备、平台与下方证书序号一致。启用后启动 Agent，检查心跳和新鲜数据。"));
  else {
    guide.append(node("p", "", "接入单只含组织、设备、资产编号、平台与代次，不含口令或私钥。"));
    const steps = node("ol");
    for (const tip of [
      "按设备 ID 签发首代证书，在受信部署机用 ops.py prepare 生成配置。",
      "核对 Broker 权限后运行 ops-server provision，再点“检查进度”。",
      "启用设备并启动 Agent，核实心跳与首个完整采样窗口。",
    ])
      steps.append(node("li", "", tip));
    guide.append(steps);
  }
  guide.append(
    row(
      !first && button("下载接入单", () => downloadSetup(d), "primary"),
      ready && button("启用设备", () => emergency(d, "enroll"), "primary"),
      button(
        "检查进度",
        async () => {
          const fresh = await api(devPath(d));
          await detail(fresh);
        },
        "",
      ),
    ),
  );
  return guide;
}
function guidance(d) {
  if (d.state === "quarantined")
    return "设备已隔离。核对变更记录和 Broker 撤权确认，隔离期间不判断业务健康。";
  if (d.state !== "enabled") return "";
  if (d.link === "unknown")
    return d.heartbeat_at
      ? "无法确认连接。先检查平台接入服务、证书有效期和 Broker，再等待新心跳。"
      : "等待首次心跳。请核对 Agent 服务、设备 ID、证书和部署 ID。";
  if (d.link !== "online") return "请检查设备供电、网络和 Agent 服务，恢复连接后再判断业务健康。";
  if (d.degraded) return "采集已降级。请核对本地队列、丢弃计数和磁盘空间。";
  if (d.freshness !== "fresh")
    return "连接正常，尚无新鲜数据。等待完整的 30 秒采样窗口，持续缺样时检查设备时钟和采集日志。";
  if (d.health === "unhealthy") return "业务异常。请查看该设备的活动告警及本地健康检查结果。";
  if (d.health === "unknown") return "当前没有可用的业务健康结果。请确认是否配置了服务探针。";
  return "";
}
function createGroup() {
  sheet(
    "新建分组",
    [field("分组 ID", "group_id"), field("名称", "name")],
    [["创建", async (data, key) => {
      await api("/device-groups", data, { key });
      return () => {
        change("groups", "", data.group_id);
        show("已创建分组 " + data.name + "。可在该组登记设备或设置通知。");
      };
    }]],
  );
}
function editDevice(d) {
  sheet("编辑设备", deviceFields(d), [
    [
      "保存",
      async (data, key) => {
        await api(devPath(d), deviceData(data, d), { method: "PATCH", key, version: d.version });
        return () => detail(device(d.device_id));
      },
    ],
  ]);
}
function emergency(d, action) {
  const protect = action !== "enroll";
  sheet(
    protect ? "紧急隔离并吊销凭据" : "启用设备",
    [
      node("p", "", d.name + " · " + d.asset_code),
      node(
        "p",
        "muted",
        protect
          ? "立即冻结平台接入，撤销全部有效和预置凭据。还需由部署人员在 Broker 核实断开并确认。"
          : "需先在部署端完成证书预置及 Broker 权限核查。",
      ),
      reason(),
    ],
    [
      [
        protect ? "确认隔离" : "确认启用",
        async (data, key) => {
          const change = await api(
            devPath(d) + "/transitions",
            { action, ...data },
            { key, version: d.version },
          );
          return (protect ? "已冻结，等待 Broker 确认。变更 ID " : "已启用。变更 ID ") + change.change_id;
        },
        protect ? "danger" : "primary",
      ],
    ],
  );
}
async function detail(d) {
  const manage = can("device_admin", d),
    security = can("security_admin", d);
  const info = [
    ["设备 ID", d.device_id],
    ["设备组", groupName(d.group_id)],
    ["资产编号", d.asset_code],
    ["系统平台", labels[d.target]],
    ["安装位置", d.site],
    ["标签", d.tags?.join("、") || "—"],
    ["负责人", d.owner_id],
    ["版本", d.version],
    ["最近心跳", time(d.heartbeat_at)],
    ["Agent", d.agent_version],
    ["配置版本", d.config_version],
    ["部署 ID", d.deployment_id],
  ];
  const contents = [facts(info)];
  const advice = guidance(d);
  if (advice) contents.unshift(node("p", "advice", advice));
  if (d.state !== "pending")
    contents.push(
      row(
        monitorLink(d),
        remoteShortcut(d),
        button("运维记录与升级", () => deviceWork(d)),
        button("小时汇总", () => hourlyMetrics(d)),
        button("关联告警", () => change("alerts", "", d.device_id)),
      ),
    );
  const session = csrf;
  let staged = false;
  if (manage || security) {
    const c = await api(devPath(d) + "/credentials");
    if (!me || session !== csrf) return;
    if (d.state === "pending" && manage) {
      const setup = c.items.length ? null : await api(devPath(d) + "/activation");
      if (!me || session !== csrf) return;
      contents.unshift(setup?.available ? activationGuide(d, setup) : setupGuide(d, c.items));
    }
    if(d.state==="enabled" && d.deployment_id)contents.unshift(enrollmentSteps(d,null,c.items.some(cert=>cert.state==="active" && Date.parse(cert.expires_at)>workTime())));
    if (c.pending_change) contents.push(node("p", "muted", "等待 Broker 确认 · " + c.pending_change));
    for (const cert of c.items) {
      staged ||= cert.state === "staged";
      contents.push(
        facts([
          ["凭据代次", cert.epoch + " · " + labels[cert.state]],
          ["证书序号", cert.serial],
          ["有效期至", time(cert.expires_at)],
          ["Broker 启用", time(cert.broker_confirmed_at)],
          [
            "撤销确认",
            cert.revoked_at ? (cert.removal_confirmed_at ? time(cert.removal_confirmed_at) : "待确认") : "—",
          ],
        ]),
      );
    }
  }
  const choices = groupChoices().filter(([g]) => g !== d.group_id);
  contents.push(
    sheetActions(
      manage && button("编辑", () => editDevice(d), ""),

      manage &&
        ["enabled", "pending"].includes(d.state) &&
        choices.length &&
        button("申请调组", () => move(d, choices), ""),
      manage && d.state === "enabled" && staged && button("申请轮换", () => rotate(d), ""),
      d.state === "enabled" && can("monitoring_admin", d) && button("申请维护", () => maintenance(d), ""),
      security &&
        ["enabled", "pending"].includes(d.state) &&
        button("紧急隔离", () => emergency(d, "quarantine"), "danger"),
    ),
  );
  if (manage && d.state === "enabled" && !staged)
    contents.push(node("small", "", "轮换前请由部署人员预置下一代客户端证书。"));
  sheet(d.name, contents, [], "devices");
}
async function timeline(a) {
  const data = await api("/alerts/" + a.alert_id + "/timeline?limit=200");
  sheet(
    "告警时间线",
    [
      pair(alertTitle(a), (device(a.device_id)?.name || a.device_id) + " · " + labels[a.state]),
      sheetActions(
        notTaken(a) && can("operator", device(a.device_id)) && button("接手建单", () => ack(a), "primary"),
        incidentFor(a.alert_id) && button("查看工单", () => caseDetail(incidentFor(a.alert_id))),
        device(a.device_id) && monitorLink(device(a.device_id)),
      ),
      ...data.items.map((e) =>
      facts([
        ["时间", time(e.at)],
        [
          "事件",
          e.kind === "acknowledged"
            ? a.ack_by + " 已确认 · " + e.summary
            : e.kind === "fired"
              ? "触发"
              : "恢复",
        ],
        ...(e.deliveries || []).map((n) => [
          ["首发", "升级一", "升级二"][n.escalation],
          n.recipient + " · " + (labels[n.status] || n.status) + " · " + n.attempts + " 次",
        ]),
      ]),
    )],
  );
}
function ack(a) {
  sheet(
    "确认接手告警",
    [
      node("p", "", (device(a.device_id)?.name || a.device_id) + " · " + (labels[a.rule_id] || a.rule_id)),
      field("接手备注", "note"),
    ],
    [
      [
        "接手并建单",
        async (data, key) => {
          await api("/alerts/" + a.alert_id + "/ack", data, { key, etag: a.version });
          return () => caseDetail(incidentFor(a.alert_id));
        },
      ],
    ],
  );
}
function endWindow(w) {
  sheet(
    "提前结束维护",
    [node("p", "muted", "仍在持续的故障将恢复通知。"), reason()],
    [["结束维护", async (data, key) => {
      await api("/maintenance-windows/" + w.window_id + "/cancel", data, { key });
      return () => {
        focusResult("windows", w.window_id, "本次维护窗口");
        show("已结束维护。仍在持续的故障将恢复通知。");
      };
    }]],
  );
}
function revoke(b) {
  sheet(
    "撤销角色授权",
    [node("p", "", b.user_id + " · " + roles[b.role]), reason()],
    [["确认撤销", async (data, key) => {
      await api("/role-bindings/" + b.binding_id + "/revoke", data, { key });
      return () => {
        focusResult("bindings", b.binding_id, "本次撤销的授权");
        show("已撤销 " + b.user_id + " 的本条" + roles[b.role] + "授权。");
      };
    }, "danger"]],
  );
}
async function apply(action, d, parameters, form, key) {
  const targets = (Array.isArray(d) ? d : d ? [d] : []).map((t) => ({
    device_id: t.device_id,
    device_version: t.version,
    deployment_id: t.deployment_id,
  }));
  const created = await api(
    "/approvals",
    {
      action,
      parameters,
      targets,
      ticket: form.ticket,
      reason: form.reason,
      ...deadlines(key, action),
    },
    { key },
  );
  return trackedRequest(created);
}
function move(d, choices) {
  sheet(
    "申请移动设备",
    [field("目标分组", "group_id", "", choices), ticket(), reason()],
    [["提交申请", (f, k) => apply("move_group", d, { group_id: f.group_id, reason: f.reason }, f, k)]],
  );
}
function rotate(d) {
  sheet(
    "申请轮换证书",
    [node("p", "muted", "执行后将冻结业务接入，等待 Broker 撤旧、启新和部署确认。"), ticket(), reason()],
    [["提交申请", (f, k) => apply("rotate", d, { reason: f.reason }, f, k)]],
  );
}
function maintenance(d) {
  sheet(
    "申请维护窗口",
    [
      field("设备", "device_id", d?.device_id || "", targets()),
      field("抑制通知的规则", "rule", "", [
        ["service_down", "服务异常"],
        ["cpu_high", "CPU 持续过高"],
        ["all", "以上两项"],
        ...stage.rules.filter((r) => r.status === "active").map((r) => [r.rule_id, r.rule_id]),
      ]),
      dateInput("开始时间（本地）", "starts_at", 5),
      dateInput("结束时间（本地）", "ends_at", 65),
      ticket(),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, k) => {
          const start = Date.parse(f.starts_at), end = Date.parse(f.ends_at);
          if (start <= Date.now() - 3600000 || end <= Date.now() || end <= start || end - start > 7 * 86400000)
            throw Error("请核对维护时间。开始时间须在最近一小时内或未来，结束时间须晚于当前和开始时间，时长最多 7 天。");
          return apply(
            "maintenance_window",
            device(f.device_id),
            {
              device_id: f.device_id,
              rule_ids: f.rule === "all" ? ["service_down", "cpu_high"] : [f.rule],
              starts_at: iso(f.starts_at),
              ends_at: iso(f.ends_at),
              reason: f.reason,
            },
            f,
            k,
          );
        },
      ],
    ],
  );
}
function grant(person = "") {
  const candidates = stage.accounts.items.filter((p) => p.active && p.user_id !== me.user_id);
  if (!candidates.length)
    return sheet("需要先添加用户", [
      button("前往用户管理", () => {
        $("sheet").close();
        change("users");
      }),
    ]);
  const scopes = [
    ["org", "全组织"],
    ...groups.map((g) => ["group:" + g.group_id, "分组 · " + g.name]),
    ...devices.map((d) => ["device:" + d.device_id, "设备 · " + d.name]),
  ];
  const account = field("用户名", "user_id", person,
    candidates.map((p) => [p.user_id, p.display_name ? p.display_name + " · " + p.user_id : p.user_id]));
  const guidance = node("div");
  const eligible = (id) => readyApprovers(stage.accounts).filter((p) =>
    p.user_id !== me.user_id && p.user_id !== id);
  function checkReviewer() {
    const reviewers = eligible(account.lastChild.value);
    const blocked = !reviewers.length;
    $("submitbar").querySelector('button[type="submit"]').disabled = blocked;
    guidance.replaceChildren(blocked
      ? node("p", "guide", "缺少独立审批人。申请人和被授权人均不能审批本次授权。请先为另一位用户申请全组织审批人角色，由现有审批人批准并由申请人执行。若无人可审批，请联系部署负责人。")
      : node("small", "muted", "可独立审批 · " + reviewers.map((p) => p.user_id).join("、")));
    if (blocked) guidance.append(row(
      button("查看用户", () => change("users")),
      button(stage.accounts.initialized ? "添加用户" : "初始化审批人", () => newAccount(!stage.accounts.initialized)),
    ));
  }
  account.lastChild.onchange = checkReviewer;
  sheet(
    "申请角色授权",
    [
      account,
      guidance,
      field("角色", "role", "viewer", Object.entries(roles)),
      field("授权范围", "scope", "", scopes),
      dateInput("生效时间", "valid_from", 0),
      dateInput("失效时间", "valid_until", 1440),
      ticket(),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, k) => {
          if (!eligible(f.user_id).length) throw Error("请先核对独立审批人。");
          const [type, id] = f.scope.split(":");
          const scope = { scope: type };
          if (id) scope[type + "_id"] = id;
          return apply(
            "bind_role",
            null,
            {
              user_id: f.user_id,
              role: f.role,
              scope,
              valid_from: iso(f.valid_from),
              valid_until: iso(f.valid_until),
            },
            f,
            k,
          );
        },
      ],
    ],
  );
  checkReviewer();
}
async function execute(a, key) {
  const body = { ...a.parameters, approval_id: a.approval_id },
    target = a.targets[0];
  const route = {
    schedule: "/duty-shifts", rollout: "/rollouts", rule_change: "/alert-rules",
    bind_role: "/role-bindings", maintenance_window: "/maintenance-windows",
  }[a.action];
  if (route) {
    if (isAutomatic(a)) throw Error("自动批次由审批触发，请刷新后核对。");
    await api(route, body, { key });
    return trackedRequest(a);
  }
  const rotate = a.action === "rotate";
  if (!rotate) body.action = a.action;
  await api(devPath(target) + (rotate ? "/rotations" : "/transitions"), body, {
    key,
    version: target.device_version,
  });
  return trackedRequest(a);
}
function review(a) {
  const t = a.targets[0],
    p = a.parameters;
  const info = [
    ["状态", approvalState(a)],
    ["工单", a.ticket],
    ["申请编号", a.approval_id],
    ...(a.reviewer ? [["审批人", a.reviewer], ["审批意见", a.review_note || "历史记录未保存意见"]] : []),
    ...(a.revocation_note ? [["撤回原因", a.revocation_note]] : []),
    ...(a.result_id ? [["结果编号", a.result_id]] : []),
    ["申请人", a.applicant],
    ["原因", a.reason],
    ["执行期限", time(a.redeem_by)],
  ];
  if (t) info.push(["设备", device(t.device_id)?.name], ["设备 ID", t.device_id], ["台账版本", t.device_version]);
  if (p.group_id) info.push([a.action === "schedule" ? "设备组" : "目标组", groupName(p.group_id)]);
  if (p.rule_ids)
    info.push(
      ["规则", p.rule_ids.map((r) => labels[r] || r).join("、")],
      ["开始", time(p.starts_at)],
      ["结束", time(p.ends_at)],
    );
  if (p.role)
    info.push(
      ["授权用户", p.user_id],
      ["角色", roles[p.role]],
      ["范围", p.scope.group_id || p.scope.device_id || "全组织"],
      ["生效", time(p.valid_from)],
      ["失效", time(p.valid_until)],
    );
  if (a.action === "remote_session" && p.purpose==="workbench") info.push(
    ["审批方式",p.dual_review?"双人复核":"单人复核"],...(a.first_review?[["初审人",a.first_review.reviewer],["初审意见",a.first_review.reason],["初审时间",time(a.first_review.at)]]:[]),
    ...(p.host?hostFields(p.host):[]),
    ...(p.host_access ? hostPolicyFields(p.host_access) : []),
    ["范围",planLabel(p)],["计划从",time(p.starts_at)],["操作时长",p.minutes+" 分钟，首次进入起算，最晚至执行期限"],
    ["部署编号",t.deployment_id],["执行限制",p.inspection_level ? "本人 TOTP · 全程记录快照与操作 · 禁止主机登录、文件与服务变更" : p.host_access ? "本人 WebAuthn · 单次交接 · 强制录像 · 网关租约最多 5 秒 · "+p.gateway : p.host?"仅关联审计，不授予主机访问权限":isolatedPlan(p)?"仅限无特权隔离容器，独立登录并强制录像，不能访问宿主机或外部网络。":p.gateway?"外部终端须独立登录并强制录像 · "+p.gateway:"仅执行勾选的操作，不自动停服"],
    ...(p.follow_service?[["验收条件","跟踪指定探针的服务故障。处置独立审批，需恢复、结单及复巡。"]]:[]),
    ...(p.probe?[["核验探针",p.probe],["异常预案",p.recovery]]:[]),
    ...(p.document?[["维护文档",docLabel(p.document)],["SHA-256",p.document.sha256]]:[]));
  else if (a.action === "remote_session") info.push(
    ["范围", remoteScope(a)], ["执行限制", "仅查看平台采样和会话报告。现场停服由人员操作，恢复需另行审批。"],
    ["部署编号", t.deployment_id]);
  if(a.action==="inspect_grant")info.push(["授权用户",p.user_id],["范围","仅可申请只读巡检"],["部署编号",t.deployment_id],["资格截止",time(a.authorized_until)],...(p.previous?[["原截止",time(p.previous)]]:[]));
  if(a.action==="mfa_recovery")info.push(["申请账号",p.user_id],["审批方式","两位独立审批人核验本人"],...(a.first_review?[["初审人",a.first_review.reviewer],["初审意见",a.first_review.reason]]:[]));
  stageReview(a, info);
  // Put impact, target and requester before the audit identifiers on small screens.
  const priority = ["设备", "设备组", "目标组", "授权用户", "资格截止", "角色", "范围", "规则", "自动执行",
    "计划从","操作时长","核验探针","异常预案","维护文档","处置方案", "现场处置方案", "签名包", "执行方式", "执行限制", "申请人", "原因", "执行期限"];
  const summary = priority.flatMap(label => info.filter(([key]) => key === label));
  const details = info.filter(([key]) => key !== "状态" && !priority.includes(key));
  const elements = [node("p", "guide", nextStep(a)), facts(summary),
      node("strong", "sectionLabel", "申请详情"), facts(details)],
    actions = [], quick = [resultButton(a)];
  if(a.action==="remote_session" && p.purpose==="workbench" && p.document){
    const preview=node("pre","remoteConsole");preview.hidden=true;
    elements.splice(2,0,row(button("复核文档正文",()=>previewDocument(a,preview))),preview);
  }
  if (!["inspect_grant","mfa_recovery"].includes(a.action) && !a.consumed && a.applicant === me.user_id && ["expired", "denied", "revoked"].includes(a.state)) {
    if (staleRollout(a)) {
      const d = device(t?.device_id);
      elements.push(row(
        orgRole("release_manager") && !p.rollback_of && d && trialFits(d, {}) &&
          button("按当前设备重新规划", () => planRelease(d), "primary"),
        canView("releases") && button("查看发布批次", () => {
          releaseTab = "batches";
          change("releases", "", d?.device_id || "");
        }),
        d && button("设备详情", () => detail(d)),
      ));
    } else if (guidedInspection(a)) quick.push(guideLink(device(t.device_id)));
    else quick.push(button("重新申请", () => reapply(a), "primary"));
  }
  if (a.applicant === me.user_id && pendingApproval(a) && (a.action === "inspect_grant" || guidedInspection(a)))
    elements.unshift(node("small", "muted", "页面打开时每 5 秒核对一次审批进度。可复制申请链接交给独立审批人。"));
  if (!a.consumed && ["pending", "approved"].includes(a.state))
    quick.push(refreshRecord("刷新进度", () => trackedRequest(a)()));
  if (!a.consumed && ["pending", "approved"].includes(a.state)) {
    const path = "/approvals/" + a.approval_id,
      own = a.applicant === me.user_id;
    const reviewer = !own && orgRole("approver") && !(["bind_role","inspect_grant"].includes(a.action) && p.user_id === me.user_id);
    if (toExecute(a) && a.action === "remediation" && caseById(p.incident_id))
      quick.push(
        button("开始处置", () => caseAction(caseById(p.incident_id), "start", "开始处置"), "primary"),
      );
    else if (toExecute(a) && a.action !== "remediation") actions.push(["执行变更", (_, key) => execute(a, key)]);
    if (a.state === "pending" && reviewer && a.first_review?.reviewer!==me.user_id) {
      const opinion = field("审批意见", "reason");
      opinion.classList.add("decisionNote");
      opinion.lastChild.placeholder = "请填写批准或拒绝的理由";
      if (a.action==="mfa_recovery") {
        const confirm=field("独立身份复核","verify","",[["","未确认，不可批准"],["yes","已通过既有可信渠道与本人核对申请编号"]]);
        confirm.lastChild.required=false;
        elements.push(confirm);
      }
      elements.push(opinion);
      for (const decision of ["deny", "approve"])
        actions.push([
          decision === "deny" ? "拒绝" : "批准",
          async (f, key) => trackedRequest(await api(path + "/decision", { decision, reason: f.reason, ...(a.action==="mfa_recovery"?{identity_verified:f.verify==="yes"}:{}) }, { etag: a.version, key })),
          decision === "deny" ? "danger" : "primary",
        ]);
    } else if ((own || reviewer) && a.action === "remote_session" && a.state === "approved")
      quick.push(endRemote(a));
    else if (own || reviewer)
      quick.push(
        button(
          "撤回审批",
          () =>
            sheet(
              "撤回审批",
              [pair(labels[a.action], a.ticket), reason()],
              [["确认撤回", async (f, key) => trackedRequest(await api(path + "/revoke", f, { key })), "danger"]],
            ),
          "link danger",
        ),
      );
  }
  elements.push(row(copyApprovalLink(a), button("在审批中心定位", () => change("approvals", "", a.approval_id))));
  elements.push(sheetActions(...quick));
  sheet(labels[a.action] + " · " + approvalState(a), elements, actions, "approvals");
  $("caption").replaceChildren(guidedInspection(a) ? "受控巡检" : labels[a.action], badge(a.state, approvalState(a)));
  followInspection(a);
}
async function refresh() {
  clearTimeout(timer);
  const seq = ++generation;
  show();
  try {
    const [who,factor] = await Promise.all([api("/me"),api("/auth/mfa")]);
    if (seq !== generation) return;
    const data = await Promise.all([
      all("/devices"),
      all("/device-groups"),
      all("/alerts"),
      all("/approvals"),
      all("/maintenance-windows"),
      who.grants.some((g) => g.role === "security_admin" && g.scope === "org") ? all("/role-bindings") : [],
      loadStage(who),
      (factor.available || who.roles.some(k=>["operator","approver","auditor","monitoring_admin"].includes(k))) ? api("/workbench") : null,
      factor.available && who.grants.some(g=>g.role==="security_admin" && g.scope==="org") ? api("/inspection-access") : null,
    ]);
    if (seq !== generation) return;
    if(me&&(me.policy_version!==who.policy_version||JSON.stringify(me.grants)!==JSON.stringify(who.grants)))clearPatrol();
    me = who;
    personalFactor=factor;
    $("myFactor").hidden=!factor.available;
    [devices, groups, alerts, approvals, windows, bindings, stage, workRooms, accessData] = data;
    if (workRooms) workRooms.offset = Date.parse(workRooms.now) - Date.now();
    lastSync = new Date();
    unavailable = false;
    $("reconnect").hidden = true;
    document.querySelector("nav").inert = false;
    $("results").hidden = false;
    $("entry").hidden = $("signin").hidden = true;
    $("app").hidden = false;
    render();
    if (station && !taskFor(station.id)) stopStation(false);
    $("app").inert = false;
    if (afterSync) {
      const finish = afterSync;
      afterSync = null;
      try {
        await finish();
      } catch (err) {
        show("操作已受理。加载后续记录失败，请刷新核对。" + err.message, true);
      }
    }
  } catch (e) {
    if (seq === generation) {
      if (!me) {
        if (csrf) showEntry(e);
        return;
      }
      $("app").inert = false;
      stopStation(false);
      unavailable = true;
      document.querySelector("nav").inert = true;
      $("sheet").close();
      $("results").hidden = $("stats").hidden = true;
      $("dutyPanel").hidden=$("selectionDock").hidden=true;
      $("requests").replaceChildren();
      $("journey").replaceChildren();
      if (afterSync) show("提交已成功，正在等候刷新结果。请勿重复提交。");
      $("actions").replaceChildren();
      const box = $("reconnect");
      box.hidden = false;
      box.replaceChildren(
        node("span", "", e.message + " 数据暂不可用，10 秒后自动重试。"),
        button("立即重试", refresh, ""),
      );
    }
  } finally {
    if (seq === generation && me) timer = setTimeout(auto, unavailable ? 10000 : stage.patrol?.runs.some(r=>!r.finished)&&patrolViews.includes(view) ? 4000 : 30000);
  }
}
function auto() {
  if ($("sheet").open || document.hidden || document.activeElement?.closest("#tools input, #tools select"))
    timer = setTimeout(auto, 5000);
  else refresh();
}
$("logout").onclick = $("entryExit").onclick = async () => {
  if (!me) showEntry();
  try {
    await api("/auth/logout", {});
    history.replaceState(null, "", location.pathname);
    clearSession();
  } catch (e) {
    if (me) show(e.message, true);
    else if (csrf) showEntry(e);
  }
};
async function resume() {
  const seq = ++generation;
  // Avoid flashing a loading card on fast first visits without a session.
  const pending = setTimeout(() => { if (seq === generation) showEntry(); }, 200);
  if (!$("entry").hidden) showEntry();
  try {
    const session = await api("/auth/session");
    if (seq !== generation) return;
    csrf = session.csrf;
  } catch (e) {
    if (seq !== generation) return;
    if (e.status === 401 || e.status === 403) clearSession();
    else showEntry(e);
    return;
  } finally {
    clearTimeout(pending);
  }
  await enterConsole();
}
window.addEventListener("hashchange", () => { if (me) loadRoute(); });
window.addEventListener("pagehide", () => {
  clearSession();
  $("signin").hidden = true;
});
window.addEventListener("pageshow", resume);
