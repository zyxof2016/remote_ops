// Invoked by OPS_TEST_BENCH=1 node scripts/test_console_flow.cjs. The gateway
// double speaks the connector contract and never connects to an actual host.
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path");
const { spawnSync } = require("node:child_process");
module.exports = async function ({ login, url, button, click, item, title, close, root, gatewayKey, pair }) {
  const p = await login("duty", url + "#remote"),
    reviewer = await login("review"),
    audit = await login("observer");
  const origin = new URL(url).origin;
  for (const page of [p, reviewer, audit]) {
    page.setDefaultTimeout(16000);
    page.on("pageerror", (e) => console.error(e.message));
    page.on("response", (r) => {
      if (r.status() >= 400) console.log("HTTP", r.status(), new URL(r.url()).pathname);
    });
  }
  const station = (name, page = p) => click(page, name, "#station");
  const by = (name, page = p) => button(page, name, "#station");
  const call = (page, route, body) =>
    page.evaluate(
      async ({ route, body }) => {
        try {
          return { data: await api(route, body), status: 200 };
        } catch (e) {
          return { status: e.status };
        }
      },
      { route, body },
    );
  const auth = await call(p, "/me");
  assert.equal(auth.status, 200);
  async function until(fn, id) {
    for (let i = 0; i < 60; i++) {
      if (await p.evaluate(fn, id)) return;
      await p.waitForTimeout(2000);
    }
    throw Error("No fresh telemetry for maintenance");
  }
  await until(async () => {
    await refresh();
    return devices.some((d) => remoteReady(d) && d.services?.some((s) => s.health === "healthy"));
  });
  await p.locator("nav button").filter({ hasText: "远程运维" }).click();
  if (pair) return require("./test_host_gateway.cjs")({login,p,reviewer,audit,button,click,item,title,close,call,url,origin,gatewayKey,pair,station});
  if (process.env.OPS_TEST_SERVICE)
    return require("./test_operations.cjs")({login,p,reviewer,audit,button,click,item,title,close,call,url,until});
  if (process.env.OPS_TEST_TELEPORT)
    return require("./test_teleport.cjs")({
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
    });
  assert.equal(await button(p,"申请巡检","#opsSummary").count(),0);
  await click(p, "新建维护计划", "#opsSummary");
  assert(!(await item(p, "inspection").isChecked()));
  assert(!(await item(p, "terminal").isChecked()));
  await close(p);
  await click(p, "新建计划", "tbody");
  await title(p, "新建维护计划");
  await item(p, "metrics").uncheck();
  await item(p, "inspection").check();
  await item(p, "document").check();
  await item(p, "terminal").check();
  if (!process.env.OPS_TEST_TERMINAL_ROOT) {
    await item(p, "provider").selectOption("second");
    const catalog = (await call(p,"/workbench")).data.providers;
    assert.deepEqual(catalog.map(x=>x.id), ["default","second"]);
    assert(!JSON.stringify(catalog).includes("token"));
    assert.equal((await call(audit,"/workbench")).data.providers.length,0);
  }
  await item(p, "recovery").fill("暂停交付，核对业务探针");
  const note = "QA · isolated work note\n第二行\n";
  await item(p, "attachment").setInputFiles({
    name: "note.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(note),
  });
  await item(p, "reason").fill("保留正式监控");
  await item(p, "ticket").fill("QA-2001");
  await click(p, "提交计划");
  await title(p, "待审批");
  const id = await p.locator("#fields dt").filter({ hasText: "申请编号" }).locator("+ dd").textContent();
  const route = "/remote-sessions/" + id;
  const op = (page, action) => call(page, route + "/work", { action });
  assert.equal((await op(p, "join")).status, 409);
  const info = (await call(p, "/approvals/" + id)).data;
  assert.equal(info.parameters.document.revision, 1);
  assert(!JSON.stringify(info).includes("isolated work note"));
  await reviewer.goto(url + "#approvals/" + id);
  await title(reviewer, "待审批");
  await click(reviewer, "复核文档正文");
  await reviewer.locator("pre").filter({ hasText: "isolated work note" }).waitFor();
  await item(reviewer, "reason").fill("限定设备、文件与时间已核对");
  await click(reviewer, "批准");
  await title(reviewer, "已授权");
  assert.equal((await op(reviewer, "join")).status, 403);
  assert.equal((await call(audit, "/approvals/" + id + "/revoke", { reason: "test" })).status, 403);
  await click(p, "刷新进度");
  await title(p, "已授权");
  await click(p, "进入会话");
  await station("开始会话");
  await by("开始维护检查").waitFor();
  const { randomBytes, createHash } = require("node:crypto");
  const token = randomBytes(32).toString("hex");
  const digest = createHash("sha256").update(token).digest("hex");
  const issue = () => call(p, route + "/work", { action: "document", digest });
  assert.equal((await issue()).status, 409);
  assert.equal((await op(p, "inspect")).status, 409);
  await station("开始维护检查");
  await by("执行巡检").waitFor();
  assert.equal((await op(p, "accept")).status, 409);
  assert.equal((await op(reviewer, "inspect")).status, 403);
  await station("执行巡检");
  await p.locator("#station .inspectionRow").first().waitFor();
  const inspected=(await call(audit,route+"/events")).data.events.find(e=>e.details.kind==="inspect");
  assert.equal(inspected.details.result.provider,"agent");
  assert(inspected.details.result.services.some(x=>x.report?.outcome==="ok" && x.report.consecutive_failures===0));
  console.log("PASS inspection scope, maintenance sequence and audit");

  await by("前往文件交付").waitFor();
  const deadline = (await call(p, "/workbench")).data.items.find((x) => x.id === id).deadline;
  assert.equal((await issue()).status, 200);
  assert.equal((await op(p, "leave")).status, 200);
  assert.equal(Date.parse((await op(p, "join")).data.deadline), Date.parse(deadline));
  const { device_id, deployment_id } = info.targets[0];
  const stale = await fetch(origin + "/api/v1/workbench/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "collect",
      token,
      approval_id: id,
      device_id,
      deployment_id,
      sha256: info.parameters.document.sha256,
    }),
  });
  assert.equal(stale.status, 403);
  assert.equal((await op(p, "accept")).status, 409);
  const second = await login("duty");
  assert.equal((await op(second, "join")).status, 409);
  assert((await call(reviewer, "/workbench")).data.items.some((x) => x.id === id && x.online));
  assert.equal((await call(p, route + "/events", { kind: "metrics" })).status, 403);
  await station("终端诊断");
  await station("设备概况");
  await p.locator("#station pre").filter({ hasText: "设备概况" }).waitFor();
  assert.equal(await by("性能指标").count(), 0);
  console.log("PASS window, scope, document review, browser lease and independent supervision");
  await station("文件交付");
  const download = p.waitForEvent("download");
  await station("重新签发凭证");
  const file = await download;
  const ticket = JSON.parse(fs.readFileSync(await file.path(), "utf8"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-"));
  try {
    const receive = (device) =>
      spawnSync(
        "python3",
        [
          "-B",
          path.join(root, "scripts/receive_document.py"),
          "--origin",
          origin,
          "--device",
          device,
          "--deployment",
          ticket.deployment_id,
        ],
        { cwd: dir, input: JSON.stringify(ticket), timeout: 15000 },
      );
    assert.notEqual(receive("other").status, 0);
    assert.equal(receive(ticket.device_id).status, 0);
    assert.equal(fs.readFileSync(path.join(dir, "remote-ops-inbox", id + ".txt"), "utf8"), note);
    assert.notEqual(receive(ticket.device_id).status, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    await file.delete();
  }
  await station("刷新会话");
  await p.locator("#station dd").filter({ hasText: "已签收" }).waitFor();
  await station("终端诊断");
  if (process.env.OPS_TEST_TERMINAL_ROOT) {
    await station("连接隔离终端");
    await title(p, "登录隔离终端");
    await item(p, "gatewayKey").fill("0".repeat(64));
    await click(p, "登录并开始录像");
    await p.locator("#sheetError").filter({ hasText: "独立网关凭据无效" }).waitFor();
    await item(p, "gatewayKey").fill(gatewayKey);
    await click(p, "登录并开始录像");
    const tty = p.locator("dialog.ttyBox");
    await tty.locator(".ttyState").filter({ hasText: "录像中" }).waitFor();
    await tty.locator(".xterm-screen").click();
    await p.keyboard.type("id -u", { delay: 30 });
    await p.keyboard.press("Enter");
    await p.keyboard.type("echo OPS_ISOLATED_42", { delay: 30 });
    await p.keyboard.press("Enter");
    await p.waitForFunction(
      () => document.querySelector(".ttyBox .xterm-rows")?.textContent.split("OPS_ISOLATED_42").length === 3,
    );
    assert(
      (await tty.locator(".xterm-rows").textContent()).includes(String(process.getuid())) &&
        process.getuid() > 0,
    );
    await close(reviewer);
    await reviewer.goto(url + "#remote");
    await reviewer.locator("#actions button").filter({ hasText: "在线会话" }).click();
    await title(reviewer, "在线会话");
    await click(reviewer, "结束授权");
    await item(reviewer, "reason").fill("验证撤权时网关断开与录像归档");
    await click(reviewer, "确认结束");
    await title(reviewer, "已结束");
    await tty
      .locator(".ttyState")
      .filter({ hasText: "已断开" })
      .or(p.locator(".workTime").filter({ hasText: "已结束" }))
      .first()
      .waitFor();
    if (await tty.isVisible()) await click(p, "关闭", ".ttyBox");
    await station("审计回放");
    await by("查看终端录像").waitFor();
    await station("查看终端录像");
    await click(p, "播放录像", ".ttyBox");
    await click(p, "暂停录像", ".ttyBox");
    await tty.locator(".ttySlider").evaluate((x) => {
      x.value = x.max;
      x.dispatchEvent(new Event("input"));
    });
    await p.waitForFunction(() =>
      document.querySelector(".ttyBox .xterm-rows")?.textContent.includes("OPS_ISOLATED_42"),
    );
    await click(p, "关闭录像", ".ttyBox");
    assert((await p.locator(".workHead").innerText()).includes("会话已结束"));
    assert(!(await p.locator(".workHead").innerText()).includes("未进入"));
    const playback = (await op(audit, "recording")).data;
    const output = playback.frames.map(([_, b]) => Buffer.from(b, "base64").toString()).join("");
    assert(output.includes("OPS_ISOLATED_42") && !output.includes(gatewayKey));
    assert.equal(playback.end.reason, "authorization_ended");
    const ev = (await call(audit, route + "/events")).data.events;
    assert(!JSON.stringify(ev).includes(gatewayKey));
    assert.equal(ev.find((e) => e.details.kind === "recorded").details.result.sha256, playback.sha256);
    console.log(
      "PASS gateway authentication, live interaction, revocation, restricted archive, replay and closed status",
    );
    return;
  }
  await station("申请终端交接");
  const u = new URL(await p.locator('#sheet a[target="_blank"]').getAttribute("href"));
  assert.equal(u.origin, "https://second.invalid");
  await close(p);
  const launch = Object.fromEntries(new URLSearchParams(u.hash.slice(1)));
  const secondKey = createHash("sha256").update("second/" + gatewayKey).digest("hex");
  async function gateway(action, actor = "duty", rec = "rec_123", secret = secondKey) {
    const r = await fetch(origin + "/api/v1/workbench/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ops-Gateway": secret },
      body: JSON.stringify({ ...launch, actor, action, recording_id: rec }),
    });
    return r.status;
  }
  assert.equal(await gateway("redeem", "review"), 403);
  assert.equal(await gateway("redeem", "duty", "rec_123",gatewayKey),403);
  assert.equal(await gateway("redeem", "duty", "rec_123", "wrong"), 403);
  assert.equal(await gateway("redeem"), 200);
  assert.equal(await gateway("redeem"), 403);
  assert.equal(await gateway("authorize"), 200);
  console.log("PASS onsite integrity, single-use receipt and gateway identity checks");
  await station("维护计划");
  await until(async (id) => {
    const a = await api("/remote-sessions/" + id + "/events");
    const d = await api("/devices/" + a.session.targets[0].device_id);
    const at = Date.parse(a.events.find((e) => e.details.kind === "inspect").at);
    return (
      Date.parse(d.heartbeat_at) > at &&
      d.services?.some((x) => Date.parse(x.checked_at) > at && x.target === a.session.parameters.probe)
    );
  }, id);
  await station("核验维护结果");
  await p.locator("#station .guide").filter({ hasText: "维护验收已通过" }).waitFor();
  assert.equal((await op(p,"inspect")).status,409);
  await close(reviewer);
  await reviewer.goto(url + "#remote");
  await reviewer.locator("#actions button").filter({ hasText: "在线会话" }).click();
  await title(reviewer, "在线会话");
  await click(reviewer, "结束授权");
  await item(reviewer, "reason").fill("强制结束");
  await click(reviewer, "确认结束");
  await title(reviewer, "已结束");
  assert.equal(await gateway("authorize"), 409);
  assert.equal(await gateway("recorded"), 200);
  assert.equal((await op(p, "join")).status, 409);
  const record = (await op(audit, "recording")).data;
  assert.equal(record.url, "https://second.invalid/recordings/rec_123");
  const events = (await call(audit, route + "/events")).data.events;
  for (const kind of ["join", "begin", "collect", "receipt", "accept", "redeem", "recorded", "recording"])
    assert(events.some((e) => e.details.kind === kind));
  assert(!JSON.stringify(events).includes(ticket.token));
  assert(!JSON.stringify(events).includes("isolated work note"));
  console.log("PASS post-check, forced revocation, recording and scrubbed unified audit");
};
