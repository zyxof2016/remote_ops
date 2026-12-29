// Synthetic Teleport audit records, disposable database. Never follows a gateway URL.
const assert = require("node:assert/strict");
const { randomUUID, createHash } = require("node:crypto");
module.exports = async function ({
  login,
  p,
  audit,
  reviewer,
  call,
  origin,
  url,
  button,
  click,
  item,
  title,
  close,
  gatewayKey,
}) {
  const req = randomUUID(),
    sid = randomUUID();
  const proof = async (page, name) => {
    if (process.env.OPS_AUDIT_SHOTS)
      await page.screenshot({
        path: process.env.OPS_AUDIT_SHOTS + "/" + name + ".png",
        animations: "disabled",
      });
  };
  const supervisor = await login("admin");
  const work = (await call(p, "/workbench")).data;
  assert.equal(work.host_profiles.length, 1);
  const profile = work.host_profiles[0];
  assert.equal(profile.operator, "duty");
  assert(!JSON.stringify(work).includes("token_sha256"));
  assert.equal((await call(audit, "/workbench")).data.host_profiles.length, 0);
  await click(p,"网关接入","#opsSummary");
  await title(p,"网关接入检查");
  await click(p,"独立审计关联");
  assert((await p.locator("#fields").innerText()).includes("仅审计关联"));
  assert.equal(await button(p,"配置身份映射").count(),0);
  await proof(p,"qa-gateway");
  await close(p);
  await click(p, "主机权限", "#actions");
  await title(p, "主机权限");
  await click(p, "独立审计关联");
  await click(p, "申请审计关联");
  await item(p, "request_id").fill(req);
  await item(p, "ticket").fill("TP-QA-01");
  await item(p, "reason").fill("测试环境 · 仅关联审计事件");
  await proof(p, "qa-request");
  await click(p, "提交申请");
  await title(p, "待审批");
  const id = await p.locator("#fields dt").filter({ hasText: "申请编号" }).locator("+ dd").textContent();
  const path = "/approvals/" + id,
    route = "/remote-sessions/" + id;
  const op = (who, action, extra = {}) => call(who, route + "/work", { action, ...extra });
  const get = async () => (await call(p, path)).data;
  assert.equal((await get()).parameters.dual_review, true);
  assert.equal((await get()).parameters.host.user, profile.user);
  const decision = (who, etag) =>
    who.evaluate(
      async ({ path, etag }) => {
        try {
          await api(path + "/decision", { decision: "approve", reason: "核验申请" }, { etag });
          return 200;
        } catch (e) {
          return e.status;
        }
      },
      { path, etag },
    );
  await reviewer.goto(url + "#approvals/" + id);
  await title(reviewer, "待审批");
  await item(reviewer, "reason").fill("确认范围，提交下一位复核");
  await click(reviewer, "批准");
  await title(reviewer, "待复核");
  const first = await get();
  assert.equal(first.state, "pending");
  assert.equal(first.first_review.reviewer, "review");
  assert(!first.reviewer);
  assert.equal(await button(reviewer, "批准").count(), 0);
  assert.equal(await decision(reviewer, first.version), 403);
  assert.equal(await decision(supervisor, first.version - 1), 412);
  assert.equal((await op(p, "join")).status, 409);
  await supervisor.goto(url + "#approvals/" + id);
  await title(supervisor, "待复核");
  await proof(supervisor, "qa-review");
  await item(supervisor, "reason").fill("独立复核通过");
  await click(supervisor, "批准");
  await title(supervisor, "关联已批准");
  assert.equal((await get()).reviewer, "admin");
  await click(p, "刷新进度");
  await title(p, "关联已批准");
  await click(p, "进入会话");
  const station = (name) => click(p, name, "#station");
  await station("开始会话");
  await station("主机审计");
  assert.equal(await button(p, "文件交付", "#station").count(), 0);
  assert.equal(await button(p, "服务管理", "#station").count(), 0);
  await p.locator("#station summary").filter({ hasText: "查看身份映射与申请编号" }).click();
  await p.locator("#station details").getByText(req, { exact: true }).waitFor();
  await p
    .locator("#station")
    .getByText(/尚未收到匹配/)
    .waitFor();
  assert.equal((await op(p, "terminal", { digest: "a".repeat(64) })).status, 403);
  assert.equal((await op(p, "recording")).status, 403);
  const key = createHash("sha256")
    .update("audit/" + gatewayKey)
    .digest("hex");
  const event = (event, extra = {}) => ({
    cluster_name: profile.cluster,
    uid: randomUUID(),
    time: new Date().toISOString(),
    sid,
    event,
    ...extra,
  });
  const push = async (body, secret = key) => {
    const r = await fetch(origin + "/api/v1/teleport/audit", {
      method: "POST",
      headers: { "content-type": "application/json", "x-ops-teleport": secret },
      body: JSON.stringify(body),
    });
    return { status: r.status, ...(await r.json()) };
  };
  const start = event("session.start", {
    user: profile.user,
    server_id: profile.node_id,
    login: profile.login,
    identity: { access_requests: [req] },
    mfa_present: true,
    command: "FORBIDDEN_RAW_DATA",
  });
  assert.equal((await push(start, gatewayKey)).status, 403);
  for (const v of [
    { server_id: randomUUID() },
    { user: "other" },
    { login: "root" },
    { cluster_name: "bad" },
    { access_requests: [randomUUID()] },
    { identity: null },
    { sid: "../bad" },
  ])
    assert.equal((await push({ ...start, ...v })).status, 422);
  assert.equal((await push(event("session.end"))).status, 409);
  assert.equal((await push(start)).duplicate, false);
  assert.equal((await push(start)).duplicate, true);
  assert.equal((await push({ ...start, mfa_present: false })).status, 409);
  assert.equal((await push({ ...start, uid: randomUUID() })).status, 409);
  assert.equal((await op(audit, "teleport_replay", { sid })).status, 409);
  assert.equal((await call(reviewer, path + "/revoke", { reason: "测试撤销平台授权" })).status, 200);
  await station("刷新会话");
  await station("审计回放");
  await p.locator("#station").getByText("未确认断开", { exact: true }).waitFor();
  await p.locator("#station").getByText("有网关记录", { exact: true }).waitFor();
  await p.locator("#station").getByText("未收到锁事件", { exact: true }).waitFor();
  const lock = event("lock.created", { sid: undefined, lock_request: req });
  for (const change of [{ sid }, { user: profile.user }, { lock_request: randomUUID() }, { mfa_present: true }])
    assert.equal((await push({ ...lock, ...change })).status, 422);
  assert.equal((await push(lock)).duplicate, false);
  assert.equal((await push(lock)).duplicate, true);
  assert.equal((await push({ ...lock, event: "lock.deleted" })).status, 409);
  await station("刷新会话");
  await p.locator("#station").getByText(/^锁定申请 · /).first().waitFor();
  await p.locator("#station").getByText("未确认断开", { exact: true }).waitFor();
  assert.equal((await op(audit, "teleport_replay", { sid })).status, 409);
  await proof(p, "qa-revoked");
  assert.equal((await op(p, "join")).status, 409);
  assert.equal((await push(event("session.end"))).status, 200);
  assert.equal((await op(p, "teleport_replay", { sid })).status, 409);
  assert.equal((await push(event("session.upload"))).status, 200);
  assert.equal((await push(event("lock.deleted", { sid: undefined, lock_request: req }))).status, 200);
  assert.equal((await op(audit, "teleport_replay", { sid: randomUUID() })).status, 409);
  assert.equal(
    (await op(audit, "teleport_replay", { sid })).data.url,
    profile.origin + "/web/cluster/audit.test/session/" + sid + "/player",
  );
  await station("刷新会话");
  await button(p, "打开 Teleport 录像", "#station").waitFor();
  await proof(p, "qa-audit");
  await station("打开 Teleport 录像");
  await title(p, "Teleport 录像");
  assert.equal(
    await p.locator("#sheet a[target=_blank]").getAttribute("href"),
    profile.origin + "/web/cluster/audit.test/session/" + sid + "/player",
  );
  const log = (await call(audit, route + "/events")).data.events;
  assert(!JSON.stringify(log).includes("FORBIDDEN_RAW_DATA"));
  assert.equal(log.filter((e) => e.details.kind === "teleport_start").length, 1);
  assert.equal(log.filter((e) => e.details.kind === "teleport_lock").length, 1);
  assert.equal(log.filter((e) => e.details.kind === "teleport_unlock").length, 1);
  assert.equal(log.find((e) => e.details.kind === "teleport_start").details.result.outside_window, false);
  console.log(
    "PASS two distinct reviews, version check, no host login, scoped import, duplicate delivery, late end, recording ACL and audit",
  );
};
