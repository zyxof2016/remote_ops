// Run against demo.py's disposable loopback fixture via
// OPS_TEST_BENCH=1 OPS_TEST_SERVICE=1 node scripts/test_console_flow.cjs
const assert = require("node:assert/strict");
module.exports = async function ({
  login,
  p,
  reviewer,
  audit,
  button,
  click,
  item,
  title,
  close,
  call,
  url,
  until,
}) {
  const admin = await login("admin");
  const station = (name) => click(p, name, "#station");
  const entry = (page, name) => click(page, name, "#opsSummary");
  const proof = async (page, file) => {
    if (process.env.OPS_AUDIT_SHOTS)
      await page.screenshot({
        path: process.env.OPS_AUDIT_SHOTS + "/" + file + ".png",
        animations: "disabled",
      });
  };
  for (const page of [admin, audit]) {
    await page.locator("nav button").filter({ hasText: "远程运维" }).click();
    await page.locator("#opsSummary").waitFor();
  }
  await entry(audit, "主动维护");
  await title(audit, "接入检查");
  assert.equal(await button(audit, "提交计划").count(), 0);
  await close(audit);
  await entry(audit, "网关接入");
  assert.equal(await button(audit, "配置身份映射").count(), 0);
  await close(audit);
  await entry(admin, "网关接入");
  await title(admin, "网关接入检查");
  await click(admin, "配置身份映射");
  for (const [k, v] of Object.entries({
    provider: "demo",
    role: "diagnostic",
    operator: "duty",
    subject: "qa",
    login: "root",
  }))
    await item(admin, k).fill(v);
  assert(await button(admin, "复制映射片段").isDisabled());
  await item(admin, "login").fill("maintainer");
  const profile = JSON.parse(await admin.locator(".bindingDraft").textContent());
  assert(profile.host.deployment_id && profile.gateway.device_id && !profile.gateway.origin && !profile.gateway.token);
  await close(admin);
  await entry(p, "故障处置");
  await title(p, "故障处置");
  await close(p);
  await entry(p, "服务授权");
  assert.equal(await button(p, "配置本机授权").count(), 0);
  await close(p);
  await p.setViewportSize({ width: 390, height: 844 });
  assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
  await proof(p, "service-mobile");
  await p.setViewportSize({ width: 1340, height: 920 });
  await entry(p, "主动维护");
  await title(p, "主动维护 · 预约核验");
  assert.equal(await item(p, "terminal").count(), 0);
  await item(p, "recovery").fill("若异常，单独申请故障处置");
  await item(p, "ticket").fill("SERVICE-QA-01");
  await item(p, "reason").fill("主动核验业务探针");
  await click(p, "提交计划");
  await title(p, "待审批");
  const id = await p.locator("#fields dt").filter({ hasText: "申请编号" }).locator("+ dd").textContent();
  const path = "/remote-sessions/" + id;
  const op = (who, action) => call(who, path + "/work", { action });
  const info = (await call(p, "/approvals/" + id)).data;
  assert.equal(info.parameters.follow_service, true);
  assert.deepEqual(info.parameters.actions, ["inspection", "maintenance"]);
  await reviewer.goto(url + "#approvals/" + id);
  await title(reviewer, "待审批");
  assert((await reviewer.locator("#fields").innerText()).includes("处置独立审批"));
  await item(reviewer, "reason").fill("仅检查绑定探针");
  await click(reviewer, "批准");
  await title(reviewer, "已授权");
  await click(p, "刷新进度");
  await title(p, "已授权");
  await click(p, "进入会话");
  await station("开始会话");
  await station("开始维护检查");
  await button(p, "执行巡检", "#station").waitFor();
  assert.equal((await op(p, "accept")).status, 409);
  assert.equal((await op(reviewer, "inspect")).status, 403);
  await station("执行巡检");
  await button(p, "重新巡检", "#station").waitFor();
  await until(async (id) => {
    const data = await api("/remote-sessions/" + id + "/events");
    const d = await api("/devices/" + data.session.targets[0].device_id);
    const at = Date.parse(data.events.findLast((e) => e.details.kind === "inspect").at);
    return (
      Date.parse(d.heartbeat_at) > at &&
      d.services.some((v) => v.target === data.session.parameters.probe && Date.parse(v.checked_at) > at)
    );
  }, id);
  await station("核验维护结果");
  await p.locator("#station .guide").filter({ hasText: "维护验收已通过" }).waitFor();
  const events = (await call(p, path + "/events")).data.events;
  assert.deepEqual(events.find((e) => e.details.kind === "accept").details.result.tracked_alerts, []);
  assert.equal((await op(p, "inspect")).status, 409);
  console.log("PASS proactive plan, scoped access, mapping preview, fresh post-check and audit");
};
