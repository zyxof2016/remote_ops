async function installerDownload(setup, notice) {
  const target = setup.target;
  const r = await fetch(
    "/api/v1/agent-downloads/" + target + "?version=" + encodeURIComponent(setup.version),
    { cache: "no-store", redirect: "error" },
  );
  if (!r.ok) throw new Error("安装包暂不可用，请刷新登录状态或联系管理员。");
  const bytes = await r.arrayBuffer();
  const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
  if (hash !== setup.sha256) throw new Error("安装包校验失败，请重新打开设备详情。");
  const decode = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const pin = decode("MCowBQYDK2VwAyEANdw5fY7x1/WAKq7buc7jypxlUBfCt+vTniLugtQ7gfA=");
  const statement = [
    "remote-ops-installer-v1",
    target,
    setup.version,
    location.origin,
    location.hostname,
    String(setup.mqtt_port),
    hash,
    "",
  ].join("\n");
  try {
    const key = await crypto.subtle.importKey("spki", pin, "Ed25519", false, ["verify"]);
    if (
      !(await crypto.subtle.verify(
        "Ed25519",
        key,
        decode(setup.signature),
        new TextEncoder().encode(statement),
      ))
    )
      throw new Error();
  } catch {
    throw new Error("安装包签名校验未通过。请确认浏览器支持 Ed25519 并重新加载控制台。");
  }
  const link = node("a");
  link.href = URL.createObjectURL(new Blob([bytes], { type: "application/zip" }));
  link.download = "remote-ops-" + setup.version + "-" + target + ".zip";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  if (notice) notice.textContent = "安装包 Ed25519 签名已验证。解压全部文件后在目标设备上安装。";
  else show("签名验证通过，已开始下载。");
}

Object.assign(messages, {
  invalid_invitation: "邀请码无效、已使用或已过期，请向安全管理员申请重发。",
  protected_password: "安全管理员与审批人请使用个人改密，遗失密码需由部署负责人核验身份后恢复。",
  invalid_current_password: "请核对当前密码，并使用不同的新密码。",
  already_initialized: "本组织已有审批记录，请通过角色授权增加审批人。",
  invitation_processed: "操作已生效，请刷新列表。未收到邀请码时可重新邀请。",
  last_authority: "请先确认另一位同级负责人已激活并具有有效授权。",
  release_in_use: "该版本正在使用中，请先核对默认版本、激活码、在用设备和未完成批次。",
  archived_release: "此版本已归档，请先恢复。",
  invalid_release: "验签失败。请核对签名、平台、版本、服务地址与包完整性。",
  immutable_release: "该平台已有同版本的不同文件，请使用新版本号。",
  default_changed: "默认版本已更改。请重新打开设备详情，下载对应版本后再生成激活码。",
  transfer_busy: "正在处理另一份安装包，请稍后重试。",
});
$("sheet").addEventListener("close", () => {
  if (!$("sheet").open) {
    $("fields").replaceChildren();
    $("submitbar").replaceChildren();
    $("edit").onsubmit = null;
    $("edit").onkeydown = null;
  }
});
function passwordFields() {
  return ["新密码（至少 14 个字符）", "再次输入新密码"].map((text, i) => {
    const el = field(text, i ? "repeat" : "password", "", null, "password");
    el.lastChild.minLength = 14;
    el.lastChild.autocomplete = "new-password";
    return el;
  });
}
function passwordData(data) {
  if (data.repeat !== data.password) throw Error("两次输入的密码不一致。");
  delete data.repeat;
  return data;
}
if ($("activateUser"))
  $("activateUser").onclick = () => {
    const login = $("login").elements;
    sheet(
      "设置登录密码",
      [
        field("用户名", "user_id", login.user_id.value),
        field("一次性邀请码", "invitation", "", null, "password"),
        ...passwordFields(),
      ],
      [
        [
          "设置密码",
          async (data) => {
            for (const key of ["user_id", "invitation"]) data[key] = data[key].trim();
            const result = await api("/auth/activate", passwordData(data));
            login.user_id.value = data.user_id;
            login.password.value = "";
            $("loginError").textContent = result.granted
              ? "密码已设置，请登录。"
              : "密码已设置，待管理员完成角色授权后即可登录。";
          },
        ],
      ],
    );
  };
$("myPassword").hidden = !$("activateUser");
$("myPassword").onclick = () =>
  sheet(
    "修改我的密码",
    [
      node("p", "muted", "修改后所有会话将退出，请使用新密码登录。"),
      field("当前密码", "current", "", null, "password"),
      ...passwordFields(),
    ],
    [
      [
        "保存并退出",
        async (data) => {
          await api("/auth/password", passwordData(data));
          clearSession();
          $("loginError").textContent = "密码已更新，请重新登录。";
        },
      ],
    ],
  );
function accountResult(result, first) {
  return () => {
    const code = node("code", "grant-code", result.invitation);
    const content = [
      facts([
        ["组织 ID", me.org_id],
        ["用户名", result.user_id],
        ["下一步", first ? "本人完成登录后即可独立审批" : "申请角色，独立审批后由申请人执行授权"],
      ]),
    ];
    if (result.invitation)
      content.push(
        node("strong", "", "一次性邀请码"),
        code,
        node(
          "small",
          "",
          "仅显示一次，" +
            time(result.expires_at) +
            " 前有效。请通过受控渠道交给本人，在登录页选择「使用邀请码设置密码」。",
        ),
        button("复制邀请码", async () => {
          await navigator.clipboard.writeText(result.invitation);
          code.after(node("small", "", "已复制，请妥善保管。"));
        }),
      );
    if (!first) content.push(button("为此用户申请授权", () => grant(result.user_id), "primary"));
    sheet(first ? "审批人账号已创建" : "用户账号已就绪", content);
  };
}
function newAccount(first = false) {
  const enterprise = stage.accounts.enterprise;
  sheet(
    first ? "初始化审批人" : "添加用户",
    [
      node(
        "p",
        "guide",
        first
          ? "仅可初始化一次。请填写独立复核人的新账号，授予 365 天组织审批权。申请人和授权对象均不能审批该申请。"
          : "账号初始没有权限，创建后可继续申请角色。",
      ),
      field(enterprise ? "企业身份对应用户名" : "用户名（字母、数字、下划线或短横线）", "user_id"),
      field("姓名", "display_name"),
      reason(),
      !enterprise && node("small", "", "本人通过一次性邀请码设置密码，有效期为 24 小时。"),
    ],
    [
      [
        first ? "创建审批人" : "创建用户",
        async (data, key) => {
          const result = await api(
            "/users",
            { ...data, user_id: data.user_id.trim(), first_approver: first },
            { key },
          );
          return accountResult(result, first);
        },
      ],
    ],
  );
  const name = $("edit").elements.user_id;
  name.pattern = "[A-Za-z0-9_\\-]{1,64}";
  name.maxLength = 64;
  $("edit").elements.display_name.maxLength = 80;
}
function userDetails(p) {
  const self = p.user_id === me.user_id;
  const names = {
    rename: "编辑姓名",
    disable: "停用账号",
    enable: "启用账号",
    logout: "强制退出",
    invite: p.activated ? "重置密码" : "重新邀请",
  };
  function edit(action) {
    const desc = {
      disable: "立即终止会话，取消未使用的邀请。现有授权在停用期间失效。",
      enable: "原有未过期的授权将恢复生效。",
      logout: "将立即终止该账号的全部网页登录会话。",
      invite: "旧密码、现有会话和旧邀请码立即失效。请将新邀请码交给本人。",
    };
    sheet(
      names[action],
      [
        pair(p.display_name || p.user_id, p.user_id),
        action === "rename"
          ? field("姓名", "display_name", p.display_name)
          : node("p", "guide", desc[action]),
        reason(),
      ],
      [
        [
          "确认" + names[action],
          async (data, key) => {
            const result = await api("/users/" + p.user_id, { action, ...data }, { key, etag: p.revision });
            if (result.invitation) return accountResult(result, !!p.approver_until);
            return () => userDetails(stage.accounts.items.find((u) => u.user_id === p.user_id));
          },
          ["disable", "invite", "logout"].includes(action) ? "danger" : "primary",
        ],
      ],
    );
  }
  const privileged = p.activated && p.roles.some((r) => ["security_admin", "approver"].includes(r));
  const action = (k) => button(names[k], () => edit(k), k === "disable" ? "link danger" : "link");
  sheet("管理用户", [
    facts([
      ["用户名", p.user_id],
      ["姓名", p.display_name || "—"],
      ["账号来源",p.linked?"已关联统一账号":"本组织"],
      ["角色", p.roles.map((r) => roles[r]).join("、") || "未授权"],
      ["在线会话", p.sessions],
      ["邀请到期", time(p.invited_until)],
      ["组织审批权限到期", time(p.approver_until)],
    ]),
    sheetActions(
      action("rename"),
      !self && action(p.active ? "disable" : "enable"),
      !self && p.active && action("logout"),
      !self && p.active && !privileged && !p.linked && !stage.accounts.enterprise && action("invite"),
    ),
    privileged &&
      !stage.accounts.enterprise &&
      node("small", "", "审批人和安全管理员可自行修改密码。遗失密码需由部署负责人核验身份后恢复。"),
    sheetActions(
      p.active && !self && button("申请授权", () => grant(p.user_id)),
      button("查看角色授权", () => change("bindings", "", p.user_id)),
    ),
  ]);
}

function readyApprovers(ac) {
  return ac.items.filter((p) => p.active && Date.parse(p.approver_until) > Date.now() && (ac.enterprise || p.activated));
}
function adminButtons(bar) {
  const guide = $("journey");
  guide.replaceChildren();
  const ac = stage.accounts;
  if (ac && ["desk", "devices", "users", "bindings", "approvals"].includes(view)) {
    const ready = readyApprovers(ac);
    const waiting = ac.items.find((p) => p.active && p.approver_until && !ac.enterprise && !p.activated);
    if (!ac.initialized) {
      guide.append(
        pair("需要独立审批人", "先为另一位负责人创建审批账号，再申请角色或设备变更。"),
        button("初始化审批人", () => newAccount(true), "primary"),
      );
    } else if (!ready.length) {
      guide.append(
        pair(
          waiting ? "审批人尚未激活" : "暂无有效的组织审批人",
          waiting
            ? "请让 " + waiting.user_id + " 在登录页设置密码。邀请码过期后可重新邀请。"
            : "请联系部署负责人，核验身份后通过维护流程恢复。",
        ),
      );
      if (waiting) guide.append(button("管理审批人", () => userDetails(waiting), ""));
    } else if (view === "users") {
      guide.append(
        pair(
          "组织审批人 · " + ready.length + " 人",
          ready
            .map((p) => (p.display_name || p.user_id) + " · " + time(p.approver_until) + " 到期")
            .join("　"),
        ),
        button("角色授权", () => change("bindings")),
        button("审批中心", () => change("approvals")),
      );
    }
  }
  if (view === "users" && personalFactor?.available && orgRole("security_admin"))
    bar.append(button("登录安全", loginSecurity));
  if (view === "users") bar.append(button("添加用户", () => newAccount(), "primary", "plus"));
  if (["versions", "installers"].includes(view)) {
    if (!stage.catalogInfo.available) {
      guide.append(pair("未配置签名安装包", "请部署负责人配置接入地址、签名公钥和初始安装包。"));
    } else if (orgRole("release_manager")) {
      bar.append(button("上传签名包", uploadRelease, "primary", "plus"));
      if (view === "versions")
        guide.append(
          pair("升级已有设备", "上传后请到升级与回退申请批次，独立审批后按维护窗口实施。"),
          button("升级与回退", () => change("releases")),
        );
      else
        guide.append(
          pair("接入新设备", "在设备台账创建设备，从设备详情下载对应安装包并签发一次性激活码。"),
          button("设备台账", () => change("devices")),
        );
    }
  }
}
const fileSize = (n) => (n ? (n / 1048576).toFixed(1) + " MB" : "—");
const releasePath = (p) => "/agent-versions/" + p.target + "/" + p.version;
function adminRows(add, matches) {
  if (view === "users") {
    for (const p of stage.accounts.items) {
      const assigned = p.roles.map((r) => roles[r]).join("、");
      const state = !p.active
        ? "已停用"
        : !stage.accounts.enterprise && !p.activated
          ? Date.parse(p.invited_until) > Date.now()
            ? "待激活"
            : p.invited_until
              ? "邀请已过期"
              : "待邀请"
          : p.roles.length
            ? "正常"
            : "待授权";
      if (!matches(p.user_id, p.display_name, assigned, state)) continue;
      add(
        pair(p.display_name || p.user_id, [p.display_name?p.user_id:"",p.linked?"统一账号":""].filter(Boolean).join(" · ")),
        badge(state === "正常" ? "active" : p.active ? "pending" : "disabled", state),
        assigned || "—",
        String(p.sessions),
        row(
          p.active && p.user_id !== me.user_id && button("申请授权", () => grant(p.user_id)),
          button("管理", () => userDetails(p)),
        ),
      );
    }
    return ["姓名 / 用户名", "账号状态", "生效角色", "在线会话", "操作"];
  }
  const install = view === "installers";
  const list = stage.catalogInfo.available
    ? stage.catalogInfo.items
    : stage.packages.map((p) => ({ ...p, version: p.package_version, agent_sha256: p.sha256, sha256: null }));
  for (const p of list) {
    if (install && !p.sha256) continue;
    const only = assetFor(p, p.version)?.recovery_only;
    const mark = only
      ? "仅回退"
      : p.archived
        ? "已归档"
        : p.default
          ? "默认首装"
          : p.sha256
            ? "可下载"
            : "仅升级";
    if (!matches(p.version, labels[p.target], p.target, p.sha256, p.agent_sha256, mark)) continue;
    const buttons = row(button("详情", () => releaseDetails(p)));
    if (install) {
      if (!p.archived) buttons.prepend(button("下载 ZIP", () => installerDownload(p)));
      if (!p.archived && !p.default && orgRole("release_manager"))
        buttons.append(button("设为默认", () => selectDefault(p)));
      add(
        labels[p.target],
        "v" + p.version,
        badge(p.default ? "active" : "", mark),
        fileSize(p.installer_size),
        buttons,
      );
    } else {
      if (p.agent_size) buttons.append(button("导出签名包", () => exportRelease(p)));
      if (publishable(p) && hasPilot(p)) buttons.append(button("申请发布", () => planRelease(null, p)));
      add(
        pair("Agent " + p.version, labels[p.target]),
        badge(
          p.archived ? "" : p.agent_size ? "active" : "",
          only
            ? "仅回退"
            : p.archived
              ? "已归档"
              : p.agent_size
                ? "已验签"
                : p.agent_sha256
                  ? "已登记"
                  : p.sha256
                    ? "内置首装"
                    : "在用 · 未入库",
        ),
        p.devices == null ? "—" : String(p.devices),
        pair(time(p.registered_at), p.by),
        buttons,
      );
    }
  }
  return install
    ? ["平台", "版本", "首装状态", "文件大小", "操作"]
    : ["版本 / 平台", "签名状态", "使用设备", "登记时间 / 来源", "操作"];
}
function publishable(p) {
  const asset = assetFor(p, p.version);
  return orgRole("release_manager") && !p.archived && asset && !asset.recovery_only &&
    stage.packages.some((x) => x.target === p.target && x.package_version === p.version);
}
const hasPilot = (p) => devices.some((d) => trialFits(d, p));
function savedRelease(target, version, message) {
  return () => {
    const p = stage.catalogInfo.items.find((i) => i.target === target && i.version === version);
    if (!p) return show("已提交。请刷新后核对签名包和当前权限。", true);
    releaseDetails(p, message);
  };
}
function releaseDetails(p, message) {
  sheet("Agent " + p.version, [
    message && node("p", "guide", message),
    facts([
      ["目标平台", labels[p.target]],
      ["默认首装", p.default ? "是" : "否"],
      ["Agent 大小", fileSize(p.agent_size)],
      ["Agent SHA-256", p.agent_sha256],
      ["首装包大小", fileSize(p.installer_size)],
      ["首装包 SHA-256", p.sha256],
      ["验签方式", p.sha256 || p.agent_sha256 ? "Ed25519 · 预置发布公钥" : "此版本尚未入库"],
      ["登记时间", time(p.registered_at)],
      ["登记人", p.by],
    ]),
    sheetActions(
      p.sha256 && !p.archived && button("下载 ZIP", () => installerDownload(p), "primary"),
      p.sha256 && !p.default && !p.archived && orgRole("release_manager") && button("设为默认", () => selectDefault(p)),
      publishable(p) && hasPilot(p) && button("申请发布", () => planRelease(null, p)),
      p.default && groupChoices().length && button("登记设备", () => register(p.target)),
      p.agent_size && orgRole("release_manager") && button("导出签名包", () => exportRelease(p)),
      p.agent_size &&
        !p.default &&
        orgRole("release_manager") &&
        button(p.archived ? "恢复版本" : "归档版本", () => {
          const action = p.archived ? "恢复" : "归档";
          sheet(
            action + "版本",
            [
              pair(labels[p.target] + " · " + p.version, "归档后暂停新下载和发布，保留文件和审计记录。"),
              reason(),
            ],
            [
              [
                "确认" + action,
                async (data, key) => {
                  await api(releasePath(p) + "/archive", { ...data, archived: !p.archived }, { key });
                  return savedRelease(p.target, p.version, "已" + action + "该版本。");
                },
              ],
            ],
          );
        }),
    ),
    publishable(p) && !hasPilot(p) && node("p", "guide",
      "该平台没有已部署且低于此版本的启用设备。如需回退，请在原发布批次中申请。"),
    publishable(p) && !hasPilot(p) && button("查看发布批次", () => {
      releaseTab = "batches";
      change("releases");
    }),
  ]);
}
function selectDefault(p) {
  const previous = stage.catalogInfo.items.find((r) => r.target === p.target && r.default).version;
  sheet(
    "切换默认首装版本",
    [
      pair(labels[p.target], "v" + previous + " → v" + p.version),
      node("p", "guide", "已签发的激活码和在线设备保持原版本。需要回退时，重新选择历史版本即可。"),
      reason(),
    ],
    [
      [
        "确认切换",
        async (data, key) => {
          await api(releasePath(p) + "/default", { ...data, previous }, { key });
          return savedRelease(p.target, p.version, "默认首装版本已切换到 " + p.version + "。仅影响新签发的激活码。");
        },
      ],
    ],
  );
}
async function exportRelease(p) {
  const r = await fetch("/api/v1" + releasePath(p) + "/export", { cache: "no-store", redirect: "error" });
  if (!r.ok) throw Error("暂时无法导出签名包，请稍后重试。");
  const link = node("a");
  link.href = URL.createObjectURL(await r.blob());
  link.download = "remote-ops-" + p.version + "-" + p.target + ".rops";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}
function uploadRelease() {
  const picker = node("input");
  picker.type = "file";
  picker.accept = ".rops";
  picker.required = true;
  const label = node("label", "", "选择签名发布文件");
  label.append(picker);
  const progress = node("progress"),
    note = node("small", "", "每次上传一个平台，最大 32 MB。");
  progress.hidden = true;
  const session = csrf;
  let retryKey, file;
  sheet(
    "上传签名包",
    [
      node(
        "p",
        "guide",
        "选择由发布流水线生成或从版本页导出的 .rops 文件，包含升级程序和首装 ZIP。平台按预置公钥验签，不接收私钥。",
      ),
      label,
      progress,
      note,
      node("small", "", "相同内容重复上传不会创建新版本。上传后需在安装包管理中单独切换默认版本。"),
    ],
    [
      [
        "上传并验签",
        async () => {
          const input = picker.files[0];
          if (!input || !/\.rops$/i.test(input.name) || !input.size || input.size > 33554432)
            throw Error("请选择 32 MB 以内的 .rops 文件。");
          if (file !== input) {
            file = input;
            retryKey = crypto.randomUUID();
          }
          const size = input.size,
            bytes = await input.arrayBuffer();
          if (new TextDecoder().decode(bytes.slice(0, 6)) !== "ROPS1\n")
            throw Error("发布文件格式无效，请重新导出签名包。");
          const sha256 = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (n) =>
            n.toString(16).padStart(2, "0"),
          ).join("");
          const path = "/agent-uploads/" + retryKey;
          progress.max = size;
          progress.hidden = false;
          picker.disabled = true;
          const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
          try {
            const step = 160 * 1024;
            for (let pos = 0; pos < size; pos += step) {
              const start = performance.now();
              const key = crypto.randomUUID();
              for (let tries = 0; ; tries++) {
                if (!picker.isConnected || session !== csrf || !$("sheet").open) throw Error("已取消上传。");
                const r = await fetch("/api/v1" + path + "/chunks/" + pos / step, {
                  method: "POST",
                  body: bytes.slice(pos, pos + step),
                  redirect: "error",
                  headers: { "X-CSRF-Token": session, "Idempotency-Key": key },
                  signal: AbortSignal.timeout(20000),
                }).catch(() => null);
                if (r?.ok) break;
                if (tries >= 2 || (r && r.status < 500 && r.status !== 429)) {
                  if (r?.status === 401) clearSession();
                  throw Error("分片上传失败，请检查登录状态和网络，再重试。");
                }
                await pause(1000 * (tries + 1));
              }
              progress.value = Math.min(pos + step, size);
              note.textContent =
                "已上传 " + Math.round((100 * progress.value) / size) + "% · " + fileSize(size);
              if (performance.now() - start < 50) await pause(50);
            }
            if (!picker.isConnected || session !== csrf || !$("sheet").open) throw Error("已取消上传。");
            note.textContent = "正在校验文件完整性及两份数字签名…";
            const result = await api(path + "/commit", { size, sha256 }, { key: retryKey });
            return savedRelease(result.target, result.version,
              result.existing ? "签名包已入库，未重复登记。" : "验签通过，已入库。");
          } finally {
            picker.disabled = false;
          }
        },
      ],
    ],
  );
}
