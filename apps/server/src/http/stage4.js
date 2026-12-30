let stage = {},
  auditFilter = null,
  releaseTab = "batches";
const tiers = ["主值", "备班", "负责人"];
const systems = ["linux_x86_64", "linux_arm64", "windows_x86_64"].map((k) => [k, labels[k]]);
const canView = (k) =>
  k === "duty" ? !!stage.board && (stage.board.shifts.length>0||me.roles.some(r=>["operator","patrol_operator"].includes(r))) :
  k==="incidents" && me.roles.some(r=>["patrol_operator","patrol_manager"].includes(r)) ? true :
  k === "organizations" ? !!stage.directory :
  k === "routes"
    ? me.roles.includes("monitoring_admin")
    : k === "tasks"
      ? orgRole("release_manager")
      : k === "remote" && (accessData || personalFactor?.devices?.length || devices.some(historyAllowed)) ? true
      : k === "remote" || k === "incidents" || k === "repairs"
        ? !me.roles.every((r) => !["operator", "monitoring_admin", "approver", "auditor"].includes(r))
        : k === "users" || k === "bindings"
            ? orgRole("security_admin")
            : k === "audit"
              ? me.roles.includes("auditor")
              : k === "installers"
                ? me.roles.includes("device_admin") || orgRole("release_manager")
                : k === "versions" || k === "releases"
                  ? orgRole("release_manager")
                  : true;
async function loadStage(who) {
  const publish = who.grants.some((g) => g.role === "release_manager" && g.scope === "org");
  const catalog = publish || who.grants.some((g) => g.role === "approver" && g.scope === "org");
  const range = auditFilter || { from: iso(Date.now() - 86400000), to: iso(Date.now()) };
  const [rules, shifts, batches, configs, packages, audit, accounts, catalogInfo, flow, cases, repairs, directory, patrol,board,notices] =
    await Promise.all([
      all("/alert-rules"),
      all("/duty-shifts"),
      publish ? all("/rollouts") : [],
      catalog ? all("/config-revisions") : [],
      catalog ? all("/packages") : [],
      who.roles.includes("auditor") ? all("/audit?" + new URLSearchParams(range)) : [],
      who.grants.some((g) => g.role === "security_admin" && g.scope === "org") ? api("/users") : null,
      publish || who.roles.includes("device_admin") ? api("/agent-versions") : null,
      api("/workflow"),
      all("/incidents"),
      all("/remediation"),
      $("signInAction") ? api("/organizations") : null,
      api("/patrols"),api("/duty-board"),api("/messages"),
    ]);
  flow.inbox = [...flow.inbox, ...notices.mail]
    .sort((a,b) => Number(!!a.read)-Number(!!b.read) || Date.parse(b.at)-Date.parse(a.at)).slice(0,200);
  return { notices, rules, shifts, batches, configs, packages, audit, accounts, catalogInfo, flow, cases, repairs, directory, patrol, board };
}
function stageButtons(bar) {
  if (view === "rules" && orgRole("monitoring_admin"))
    bar.append(button("新建规则", () => editRule(), "primary", "plus"));
  if (view === "shifts" && orgRole("monitoring_admin"))
    bar.append(button("申请排班", () => planShift(), "primary", "plus"));
  if (view === "releases")
    bar.append(button("存量设备迁移", migrationGuide), button("新建配置", configure, ""), button("申请发布", planRelease, "primary", "plus"));
  if (view === "audit") {
    if (auditFilter)
      bar.append(
        button("重置", () => {
          auditFilter = null;
          return refresh();
        }),
      );
    bar.append(button("筛选日志", findAudit, "primary", "search"));
  }
}
function releaseTabs(tools) {
  const tabs = row();
  for (const [key, text] of [
    ["batches", "发布批次"],
    ["configs", "配置版本"],
  ]) {
    const b = button(
      text + " " + stage[key].length,
      () => {
        releaseTab = key;
        change("releases");
      },
      "step" + (key === releaseTab ? " active" : ""),
    );
    b.setAttribute("aria-pressed", key === releaseTab);
    tabs.append(b);
  }
  tools.prepend(tabs);
}
const condition = (r) => "> " + r.trigger_min_pct + "% · " + r.trigger_windows + " 个窗口";
const recovery = (r) => "< " + r.recover_max_pct + "% · " + r.recover_windows + " 个窗口";
const batchName = (b) =>
  (b.rollback_of ? "回退 · " : "") +
  [b.package_version && "Agent " + b.package_version, b.config_id && b.config_id + " v" + b.config_version]
    .filter(Boolean)
    .join(" / ");
function stageRows(add, matches) {
  if (view === "rules") {
    const seen = new Set();
    for (const r of stage.rules) {
      const latest = !seen.has(r.rule_id);
      seen.add(r.rule_id);
      if (selectedResult && (r.rule_id !== selectedResult.result_id || r.version !== selectedResult.version)) continue;
      if (!matches(r.rule_id + " v" + r.version, r.metric, labels[r.metric], labels[r.severity])) continue;
      add(
        pair(r.rule_id, "v" + r.version + " · " + labels[r.metric]),
        labels[r.severity],
        pair(condition(r), "恢复 " + recovery(r)),
        badge(r.status),
        row(
          latest && orgRole("monitoring_admin") && button("修改", () => editRule(r)),
          approvalLink(r.rule_id, "rule_change", r.version),
          button("告警记录", () => change("alerts", "", r.rule_id)),
        ),
      );
    }
    return ["自定义规则 / 监控项", "级别", "触发与恢复条件", "状态", "操作"];
  }
  if (view === "shifts") {
    for (const s of stage.shifts) {
      if (selectedResult && selectedResult.result_id !== s.shift_id) continue;
      if (!matches(s.shift_id, s.user_id, s.group_id, groupName(s.group_id), tiers[s.tier])) continue;
      const ended = s.cancelled_at || Date.parse(s.ends_at) <= Date.now();
      add(
        groupName(s.group_id),
        s.user_id,
        tiers[s.tier],
        pair(time(s.starts_at), time(s.ends_at)),
        ended
          ? badge("expired", s.cancelled_at ? "已取消" : "已结束")
          : !s.eligible
            ? badge("failed", "无权限")
            : Date.parse(s.starts_at) > Date.now()
              ? badge("pending", "未开始")
              : badge("active", "值班中"),
        row(
          approvalLink(s.shift_id, "schedule"),
          canView("routes") && button("通知设置", () => change("routes", "", s.group_id)),
          !ended && orgRole("monitoring_admin") && button("申请取消", () => planShift(s)),
        ),
      );
    }
    return ["设备组", "值班人员", "层级", "开始 / 结束", "状态", "操作"];
  }
  if (view === "audit") {
    for (const l of stage.audit) {
      if (!matches(l.actor_id, l.device_id, l.action, l.summary, l.trace_id, device(l.device_id)?.name))
        continue;
      add(
        time(l.at),
        l.actor_id,
        l.action,
        device(l.device_id)?.name || l.device_id || "全组织",
        badge(
          ["ok", "verified"].includes(l.outcome) ? "active" : "pending",
          l.outcome === "ok" ? "成功" : labels[l.outcome] || l.outcome,
        ),
        button("详情", () =>
          sheet("审计记录", [
            facts([
              ["摘要", l.summary],
              ["记录 ID", l.audit_ref],
              ["跟踪 ID", l.trace_id],
              ["执行人", l.actor_id],
              ["设备", l.device_id],
              ["时间", time(l.at)],
              ["结果", l.outcome],
            ]),
          ]),
        ),
      );
    }
    return ["时间", "执行人", "操作", "设备", "结果", "查看"];
  }
  if (releaseTab === "configs") {
    for (const c of stage.configs)
      if (matches(c.config_id, c.target, labels[c.target], c.version))
        add(
          c.config_id,
          "v" + c.version,
          labels[c.target],
          c.probe_interval_secs + " 秒",
          row(
            button("创建新版本", () => configure(c)),
            devices.some((d) => trialFits(d, { config: c, target: c.target })) &&
              button("申请发布", () => planRelease(null, { config: c, target: c.target })),
          ),
        );
    return ["配置 ID", "版本", "系统平台", "服务检查间隔", "操作"];
  }
  for (const b of stage.batches) {
    if (!fits(b)) continue;
    if (
      !matches(
        b.rollout_id,
        b.approval_id,
        ...b.targets.map((t) => t.device_id),
        batchName(b),
        labels[b.state],
        ...b.targets.map((t) => device(t.device_id)?.name),
      )
    )
      continue;
    const count = b.targets.filter((t) => t.state === "verified").length;
    const meter = node("progress", "meter");
    meter.max = b.targets.length;
    meter.value = count;
    meter.setAttribute("aria-label", "验收进度");
    const progress = node("div", "", count + " / " + b.targets.length + " 已通过");
    progress.append(meter);
    add(
      pair(batchName(b), (b.automatic ? "自动 · " : "人工 · ") + b.rollout_id.slice(0, 12)),
      time(b.created_at),
      progress,
      b.max_parallel,
      badge(b.state === "completed" ? "active" : b.state === "running" ? "queued" : b.state, labels[b.state]),
      button("查看批次", () => batchDetail(b)),
    );
  }
  return ["版本 / 批次", "创建时间", "验收进度", "并发上限", "状态", "操作"];
}
function optional(label, name, initial = "") {
  const el = field(label, name, initial);
  el.lastChild.required = false;
  return el;
}
function findAudit() {
  const f = auditFilter || {};
  sheet(
    "筛选审计日志",
    [
      dateInput("开始时间", "from", -1440),
      dateInput("结束时间", "to", 1),
      optional("执行人", "actor_id", f.actor_id),
      optional("设备 ID", "device_id", f.device_id),
      optional("操作", "action", f.action),
      optional("跟踪 ID", "trace_id", f.trace_id),
    ],
    [
      [
        "查询",
        (data) => {
          const span = Date.parse(data.to) - Date.parse(data.from);
          if (!(span > 0 && span <= 31 * 86400000)) throw Error("请选择 31 天以内的有效范围。");
          auditFilter = Object.fromEntries(
            Object.entries({ ...data, from: iso(data.from), to: iso(data.to) }).filter(([, v]) => v),
          );
          query = "";
          page = 0;
          return "已更新查询范围。";
        },
      ],
    ],
  );
}
function configure(c) {
  sheet(
    "新建配置版本",
    [
      field("配置 ID", "config_id", c?.config_id),
      field("目标平台", "target", c?.target, systems),
      field(
        "服务检查间隔（5 至 30 秒）",
        "probe_interval_secs",
        c?.probe_interval_secs || 15,
        null,
        "number",
      ),
      node("small", "", "保存后不可修改。通过审批和灰度发布后，配置才会在设备上生效。"),
    ],
    [
      [
        "保存版本",
        async (f, key) => {
          const saved = await api("/config-revisions", { ...f, probe_interval_secs: +f.probe_interval_secs }, { key });
          return () => {
            releaseTab = "configs";
            change("releases", "", saved.config_id);
            show(saved.config_id + " v" + saved.version + " 已保存。申请发布并通过验收后，配置才会生效。");
          };
        },
      ],
    ],
  );
}
function trialFits(d, preset) {
  return d.state === "enabled" && d.deployment_id &&
    (!preset.target || preset.target === d.target) &&
    (!preset.version || newer(preset.version, d.agent_version)) &&
    (!preset.config || preset.config.version > d.config_version);
}
function planRelease(initial, preset = {}) {
  const list = devices.filter((d) => trialFits(d, preset));
  if (!list.length || (initial && !list.includes(initial)))
    return sheet("暂无可选试点", [
      node("p", "guide", "请核对已启用设备的平台、部署状态和当前版本。目标版本须高于设备实报版本。"),
      button("查看设备台账", () => change("devices", "", preset.target ? labels[preset.target] : "")),
    ]);
  const trial = field(
      "试点设备",
      "trial",
      initial?.device_id || "",
      list.map((d) => [d.device_id, d.name + " · " + labels[d.target]]),
    ),
    options = node("div"),
    more = node("div");
  function rebuild() {
    const d = device(trial.lastChild.value);
    const packages = stage.packages.filter(
        (p) =>
          p.target === d.target &&
          newer(p.package_version, d.agent_version) &&
          assetFor(d, p.package_version) &&
          !assetFor(d, p.package_version).recovery_only,
      ),
      configs = stage.configs.filter((c) => c.target === d.target && c.version > d.config_version);
    const automatic = packages.length && !updateBlock(d);
    const mode = field("执行方式", "mode", preset.config ? "manual" : automatic ? "auto" : "", [
      ...(!automatic ? [["", "请选择执行方式"]] : []),
      ...(automatic ? [["auto", "批准后自动升级，验收失败自动回退"]] : []),
      ["manual", "人工交接，逐批放行"],
    ]);
    options.replaceChildren(
      initialCheck(d),
      !packages.length
        ? node("p", "guide", "没有比当前 Agent 更新的可发布签名包。" +
            (configs.length ? "如只更新配置，请选择人工交接和配置版本。" : "请先上传新签名包或新建配置。"))
        : node("small", "muted", "自动升级必须选择新签名包。只更新配置请使用人工交接。"),
      row(
        updateBlock(d) && button("检查更新组件", () => migrationGuide(d)),
        !sourceOk(d) && button("查看服务健康", () => serviceDetail(d)),
        (!priorOk(d) || !packages.length) && button("核对签名包", () => change("versions", "", d.target)),
        !packages.length && stage.catalogInfo?.available && button("上传签名包", uploadRelease),
        !configs.length && button("新建配置", () => configure({ target: d.target })),
        !inWindow(d) && !nextWindow(d) && can("monitoring_admin", d) && button("申请维护", () => maintenance(d)),
        !inWindow(d) && button("查看维护窗口", () => change("windows", "", d.device_id)),
      ),
      mode,
      node("small", "muted", "自动模式需要签名包与有效维护窗口。先升级试点，连续观察 " + stage.flow.observation_secs + " 秒并收到确认后自动放行后续批次。"),
      field("签名包", "package", preset.version || "", [
        ["keep", "保留现有版本"],
        ...packages.map((p) => [p.package_version, "Agent " + p.package_version]),
      ]),
      field("配置版本", "config", preset.config?.version || "", [
        ["keep", "保留现有配置"],
        ...configs.map((c) => [
          c.version,
          c.config_id + " v" + c.version + " · " + c.probe_interval_secs + " 秒",
        ]),
      ]),
    );
    if (!packages.length && !configs.length) {
      options.querySelectorAll("label, small.muted").forEach((x) => x.remove());
    }
    const others = list.filter((o) => o !== d && o.target === d.target);
    more.replaceChildren();
    if (others.length) more.append(node("small", "", "后续设备按以下顺序放行，可只选试点"));
    for (const other of others) {
      const l = node("label", "pick"),
        cb = node("input");
      cb.type = "checkbox";
      cb.name = "next_" + other.device_id;
      l.append(cb, other.name + " · " + other.asset_code + " · " + (updateBlock(other) || "自动升级就绪"));
      more.append(l);
    }
  }
  function checkSelection() {
    const { mode, package: pkg, config } = $("edit").elements;
    const selected = pkg?.value && pkg.value !== "keep";
    $("submitbar").querySelector('button[type="submit"]').disabled = !mode?.value ||
      (!selected && (mode.value === "auto" || !config?.value || config.value === "keep"));
  }
  trial.lastChild.onchange = () => { rebuild(); checkSelection(); };
  options.onchange = checkSelection;
  rebuild();
  sheet(
    "申请灰度发布",
    [
      trial,
      options,
      more,
      field("单批并发上限（1 至 100）", "limit", "1", null, "number"),
      ticket(),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, key) => {
          if (!["auto", "manual"].includes(f.mode)) throw Error("请选择可用的执行方式。");
          const selected = [device(f.trial), ...list.filter((d) => f["next_" + d.device_id])];
          const params = { device_ids: selected.map((d) => d.device_id), max_parallel: +f.limit };
          if (f.package !== "keep") params.package_version = f.package;
          if (f.mode === "auto") {
            if (!params.package_version) throw Error("自动升级需要选择目标签名包。");
            for (const d of selected) {
              const blocked = updateBlock(d);
              if (blocked) throw Error(d.name + " · " + blocked);
            }
            params.automatic = true;
          }
          if (f.config !== "keep")
            params.config = {
              config_id: stage.configs.find((c) => c.version === +f.config).config_id,
              version: +f.config,
            };
          if (!params.config && !params.package_version) throw Error("请选择要发布的签名包或配置版本。");
          for (const d of selected) {
            if (!sourceOk(d) || !priorOk(d)) throw Error(d.name + " 未通过健康或回退材料检查。");
            if (
              (params.package_version && !newer(params.package_version, d.agent_version)) ||
              (params.config && params.config.version <= d.config_version)
            )
              throw Error(d.name + " 的目标版本应高于当前版本。");
          }
          return apply("rollout", selected, params, f, key);
        },
      ],
    ],
  );
  checkSelection();
}
function batchDetail(b) {
  const entries = [
    facts([
      ["批次 ID", b.rollout_id],
      ["执行方式", b.automatic ? "自动升级 · 首台通过后每批最多 " + b.max_parallel + " 台" : "人工交接"],
      ["版本", batchName(b)],
      ["状态", labels[b.state]],
      ["审批 ID", b.approval_id],
    ]),
  ];
  entries.push(row(
    taskFor(b.approval_id) && button("审批记录", () => review(taskFor(b.approval_id))),
    button("查看实施任务", () => change("tasks", "", b.rollout_id)),
  ));
  const busy = b.targets.some((t) => ["verifying", "unconfirmed"].includes(t.state));
  for (const [i, t] of b.targets.entries()) {
    const why = {
      awaiting_samples: "等待完整采样",
      awaiting_heartbeat: "等待心跳",
      version_mismatch: "版本不符",
      degraded: "健康异常",
      observing: "持续观察中",
      accepted: "验收通过",
    };
    const info = [
      [i ? "第 " + (i + 1) + " 台" : "试点", device(t.device_id)?.name || t.device_id],
      ["设备 ID", t.device_id],
      ["状态", phaseLabel(t)],
    ];
    if (t.update) {
      info.push(["最近变化",time(t.update.at)]);
      if (t.update.reason) info.push(["回退或阻塞原因",updateReasons[t.update.reason] || t.update.reason]);
      if (t.observed_since && t.state === "verifying")
        info.push(["观察剩余",Math.max(0,Number(stage.flow.observation_secs)-Math.floor((Date.now()-Date.parse(t.observed_since))/1000))+" 秒，仍需新心跳与确认"]);
      if (t.update.phase === "queued" && t.state === "ready")
        info.push(["领取条件", device(t.device_id) && inWindow(device(t.device_id)) ? "窗口已生效，等待设备检查" : "等待批准的维护窗口"] );
    }
    if (t.evidence)
      info.push(
        ["依据", why[t.evidence.reason] || "等待上报"],
        ["部署 ID", t.deployment_id],
        ["操作 ID", t.operation_id],
        ["观察开始", time(t.observed_since)],
      );
    if (t.deadline)
      info.push(
        ["实施截止", time(t.deadline)],
        ["原版本", t.evidence?.previous_agent],
        ["要求服务", t.evidence?.required_services?.join("、") || "无"],
      );
    entries.push(facts(info));
    if (!b.automatic) handoffControls(b, t, entries);
    if (
      !b.rollback_of && (!b.automatic || t.state === "verified") &&
      b.state !== "running" &&
      ["unconfirmed", "verified", "verifying"].includes(t.state) &&
      device(t.device_id)?.deployment_id === t.deployment_id &&
      t.evidence?.previous_agent
    ) {
      entries.push(button("申请回退此设备", () => requestRecovery(b, t), "link danger"));
    }
  }
  const actions = [];
  const act = (action, title) =>
    actions.push([
      title,
      async (f, key) => {
        await api("/rollouts/" + b.rollout_id + "/" + action, f, { key, etag: b.version });
        return () => batchDetail(stage.batches.find((item) => item.rollout_id === b.rollout_id));
      },
      action === "cancel" ? "danger" : "primary",
    ]);
  if (b.state === "running") {
    act("pause", "暂停发布");
    if (!b.automatic && !busy && !b.targets.some((t) => t.state === "ready") && b.targets.some((t) => t.state === "waiting"))
      act("advance", "放行下一批");
  }
  if (!busy && b.state === "paused" && !b.targets.some((t) => ["failed","restored","blocked"].includes(t.update?.phase))) act("resume", "恢复发布");
  if (!busy && ["paused", "running"].includes(b.state)) act("cancel", "终止发布");
  if (b.automatic && ["running", "paused"].includes(b.state)) {
    if (b.state === "paused" && b.targets.some((t) => ["restored","failed"].includes(t.update?.phase)))
      entries.push(node("p", "guide", "后续设备已暂停。确认恢复后终止本批次，修复问题再发起申请。"));
    entries.push(sheetActions(button("刷新自动任务", async () => {
      await refresh();
      const next = stage.batches.find((q) => q.rollout_id === b.rollout_id);
      if (!unavailable && me && next) batchDetail(next);
    })));
  }
  if (actions.length) entries.push(reason());
  sheet("发布批次", entries, actions);
}
function operatorGuide() {
  return [
    node("p", "guide", "请先由安全管理员为该组授权值班运维人员。"),
    canView("bindings") && button("前往角色授权", () => change("bindings")),
  ].filter(Boolean);
}
function planShift(s, selected = "") {
  const options = stage.flow.routes.filter((r) => r.choices.length);
  if (!s && (!options.length || (selected && !options.some((r) => r.group_id === selected))))
    return sheet("缺少可排班人员", operatorGuide());
  const groupsField = field("设备组", "group_id", selected, options.map((r) => [r.group_id, groupName(r.group_id)]));
  const person = field("值班人员", "user_id", "", []);
  const choose = () => {
    const route = options.find((r) => r.group_id === groupsField.lastChild.value);
    person.lastChild.replaceChildren(new Option("请选择值班人员", ""),
      ...route.choices.map((name) => new Option(name, name)));
  };
  groupsField.lastChild.onchange = choose;
  if (!s) choose();
  sheet(
    s ? "申请取消排班" : "申请值班排班",
    [
      ...(s
        ? [
            facts([
              ["设备组", groupName(s.group_id)],
              ["值班人员", s.user_id],
              ["开始", time(s.starts_at)],
              ["结束", time(s.ends_at)],
            ]),
          ]
        : [
            groupsField,
            person,
            field(
              "值班层级",
              "tier",
              "0",
              tiers.map((v, i) => [i, v]),
            ),
            dateInput("开始时间", "starts_at", 0),
            dateInput("结束时间", "ends_at", 480),
          ]),
      ticket(),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, k) => {
          const { group_id, user_id, tier, starts_at, ends_at } = s || f;
          return apply(
            "schedule",
            null,
            {
              group_id,
              user_id,
              tier: +tier,
              starts_at: iso(starts_at),
              ends_at: iso(ends_at),
              ...(s ? { cancel_shift_id: s.shift_id } : {}),
            },
            f,
            k,
          );
        },
      ],
    ],
  );
}
function editRule(r) {
  sheet(
    r ? "修改规则" : "新建规则",
    [
      r
        ? facts([
            ["规则", r.rule_id],
            ["当前版本", r.version],
          ])
        : field("规则 ID（以 custom_ 开头）", "rule_id", "custom_"),
      field(
        "指标",
        "metric",
        r?.metric,
        ["cpu_pct", "memory_pct"].map((k) => [k, labels[k]]),
      ),
      field(
        "级别",
        "severity",
        r?.severity,
        ["warning", "critical", "info"].map((k) => [k, labels[k]]),
      ),
      field("触发 · 窗口最小值大于 (%)", "high", r?.trigger_min_pct ?? 90),
      field("连续触发窗口数", "count", r?.trigger_windows ?? 10),
      field("恢复 · 窗口最大值小于 (%)", "low", r?.recover_max_pct ?? 75),
      field("连续恢复窗口数", "clear", r?.recover_windows ?? 4),
      r &&
        field("发布状态", "disabled", "no", [
          ["no", "启用新版本"],
          ["yes", "停用规则"],
        ]),
      ticket(),
      reason(),
    ],
    [
      [
        "提交申请",
        (f, key) =>
          apply(
            "rule_change",
            null,
            {
              rule_id: r?.rule_id || f.rule_id,
              metric: f.metric,
              severity: f.severity,
              trigger_min_pct: +f.high,
              recover_max_pct: +f.low,
              trigger_windows: +f.count,
              recover_windows: +f.clear,
              expected_version: r?.version || 0,
              disabled: f.disabled === "yes",
            },
            f,
            key,
          ),
      ],
    ],
  );
}
function stageReview(a, info) {
  const p = a.parameters;
  if (a.action === "remediation") {
    info.push(["关联工单",p.incident_id]);
    if (p.automatic) info.push(["自动执行",repairLabel(p.automatic)],["执行限制","仅当前部署，批准后自动领取一次"],["恢复验收","三次健康采样、告警恢复和新心跳，负责人核实结单"]);
    else info.push(["现场处置方案", p.plan]);
  }
  if (a.action === "schedule")
    info.push(
      ["安排", (p.cancel_shift_id ? "取消 · " : "") + tiers[p.tier]],
      ["值班人", p.user_id],
      ["开始", time(p.starts_at)],
      ["结束", time(p.ends_at)],
    );
  if (a.action === "rule_change")
    info.push(
      ["规则", p.rule_id + " · " + (p.disabled ? "停用" : "发布")],
      ["指标", labels[p.metric] + " · " + labels[p.severity]],
      ["触发", condition(p)],
      ["恢复", recovery(p)],
    );
  if (a.action === "rollout") {
    if (p.rollback_of) info.push(["单台回退", p.rollback_of]);
    info.push(
      ["执行方式", p.automatic ? "批准即排队，试点通过后自动分批" : "人工交接"],
      ...(p.automatic ? [["失败保护","仅恢复每台设备本次变更前的程序和配置，暂停后续批次"],["健康观察",stage.flow.observation_secs + " 秒并等待本机回执"]] : []),
      ["签名包", p.package_version || "保留现有版本"],
      [
        "配置",
        p.config
          ? p.config.config_id + " v" + p.config.version
          : p.rollback_of
            ? "恢复本机配置 v1"
            : "保留现有配置",
      ],
      ["并发上限", p.max_parallel],
    );
    const platform = device(a.targets[0]?.device_id)?.target;
    if (p.package_version)
      info.push([
        "SHA-256",
        stage.packages.find((x) => x.package_version === p.package_version && x.target === platform)?.sha256,
      ]);
    if (p.config)
      info.push([
        "检查间隔",
        stage.configs.find((x) => x.version === p.config.version)?.probe_interval_secs + " 秒",
      ]);
    a.targets.forEach((t, i) =>
      info.push([
        i ? "后续 " + i : "试点",
        (device(t.device_id)?.name || "") +
          " · " +
          t.device_id +
          " · v" +
          t.device_version +
          " · " +
          t.deployment_id + (p.automatic && !a.consumed && a.state === "pending"
            ? " · 当前实报 " + (device(t.device_id)?.agent_version || "待核实") + " / 配置 v" +
              (device(t.device_id)?.config_version || "待核实") : ""),
      ]),
    );
  }
}
function requestRecovery(batch, t) {
  const d = device(t.device_id),
    e = t.evidence;
  const pkg = stage.packages.find((p) => p.target === d.target && p.package_version === e.previous_agent);
  const previous = stage.configs.find((c) => c.version === e.previous_config && c.target === d.target);
  const info = facts([
    ["设备", d.name],
    ["原发布", batch.rollout_id],
    ["回退至", "Agent " + e.previous_agent + " / 配置 v" + e.previous_config],
    ["旧包摘要", pkg?.sha256],
  ]);
  const params = {
    ...(batch.automatic ? {automatic:true} : {}),
    rollback_of: batch.rollout_id,
    device_ids: [d.device_id],
    max_parallel: 1,
    package_version: e.previous_agent,
  };
  if (previous) params.config = { config_id: previous.config_id, version: previous.version };
  if (!pkg || (!previous && e.previous_config !== 1)) {
    sheet("缺少回退材料", [info, node("p", "error", "请部署人员核对原始签名包与配置版本。")]);
    return;
  }
  sheet(
    "申请单台回退",
    [
      info,
      node("p", "muted", batch.automatic ? "独立审批后自动回退并验收。若回退版本验收失败，本机恢复切换前的版本。" : "批准后由部署人员现场切换并重新验收。尚未放行的原批次目标将被取消。"),
      ticket(),
      reason(),
    ],
    [["提交申请", (f, key) => apply("rollout", d, params, f, key), "danger"]],
  );
}

async function hourlyMetrics(d, metric = "cpu_pct", hours = 24) {
  const end = Math.floor(Date.now() / 3600000) * 3600000 + 3600000;
  const args = new URLSearchParams({ from: iso(end - hours * 3600000), to: iso(end), metric });
  const items = await all(devPath(d) + "/metrics/hourly?" + args);
  const controls = row(
    ...["cpu_pct", "memory_pct"].map((k) =>
      button(labels[k], () => hourlyMetrics(d, k, hours), k === metric ? "step active" : "step"),
    ),
    ...[24, 168].map((n) =>
      button(
        n === 24 ? "24 小时" : "7 天",
        () => hourlyMetrics(d, metric, n),
        n === hours ? "step active" : "step",
      ),
    ),
  );
  const view = [
    node("strong", "", d.name),
    controls,
    node("small", "", "仅展示已汇总的时段，均值按可信采样点数加权。"),
  ];
  if (!items.length) view.push(node("p", "muted", "所选时段尚无汇总数据。"));
  for (const i of items.reverse()) {
    const pct = (v) => (v == null ? "—" : v.toFixed(1) + "%");
    view.push(
      facts([
        ["小时起点", time(i.hour)],
        ["配置 / 周期", "v" + i.config_version + " / " + i.window_s + " 秒"],
        ["均值", pct(i.mean)],
        ["最低 / 最高", pct(i.min) + " / " + pct(i.max)],
        ["采样点", i.samples],
        ["完整 / 已收窗口", i.complete_windows + " / " + i.windows],
        ["历史 / 时间不可信", i.historical_windows + " / " + i.untrusted_windows],
      ]),
    );
  }
  sheet("小时汇总", view);
}
