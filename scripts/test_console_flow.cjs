/** Run with Node and the playwright library after cargo build --workspace.
 * The only target is the fresh, disposable loopback fixture created here.
 */
"use strict";
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { once } = require("node:events");

async function run() {
  const root = path.resolve(__dirname, "..");
  const gatewayKey = process.env.OPS_TEST_BENCH ? require("node:crypto").randomBytes(32).toString("hex") : "";
  const pair = process.env.OPS_TEST_HOST ? require("node:crypto").generateKeyPairSync("ed25519") : null;
  const server = spawn("python3", ["-Bu", "scripts/demo.py", "--preview"], {
    cwd: root,
    env: {...process.env, OPS_TEST_WORKBENCH_KEY:gatewayKey, OPS_TEST_HOST_PUBLIC:pair?.publicKey.export({format:"jwk"}).x},
    stdio: ["ignore", "pipe", "pipe"],
  });
  let browser;
  const stopped = once(server, "exit");
  const errors = [];
  let diagnostic = "";
  server.stderr.on("data", chunk => { diagnostic = (diagnostic + chunk).slice(-2048); });
  try {
    const [url, auth] = await new Promise((resolve, reject) => {
      let log = "";
      const timeout = setTimeout(() => reject(Error("demo startup timed out")), 150000);
      server.stdout.on("data", (chunk) => {
        log = (log + chunk).slice(-2048);
        const m = log.match(/管理控制台 (http:\/\/127\.0\.0\.1:\d+\/console).*?cat (\/[^\n]+\/accounts)\n/);
        if (m) {
          clearTimeout(timeout);
          resolve(m.slice(1));
        }
      });
      stopped.then(() => {
        clearTimeout(timeout);
        reject(Error("demo exited before login. " + diagnostic));
      });
    });
    const accounts = Object.fromEntries(
      fs
        .readFileSync(auth, "utf8")
        .trim()
        .split("\n")
        .map((x) => x.split(" ")),
    );
    browser = await chromium.launch();
    async function login(user, address = url, width = 1340) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(10000);
      page.on("pageerror", (e) => errors.push(e.message));
      await page.goto(address);
      for (const [key, value] of Object.entries({
        user_id: user,
        password: accounts[user],
      }))
        await page.locator('#login [name="' + key + '"]').fill(value);
      await page.locator("#login").getByRole("button", { name: "登录", exact: true }).click();
      await page.locator("#app").waitFor();
      return page;
    }
    const button = (p, name, scope = "#sheet") => p.locator(scope).getByRole("button", { name, exact: true });
    const click = (p, name, scope) => button(p, name, scope).click();
    const item = (p, key) => p.locator('#fields [name="' + key + '"]');
    const title = (p, text) => p.locator("#caption").filter({ hasText: text }).waitFor();
    const close = (p) => p.locator("#close").click();
    if (process.env.OPS_TEST_MFA === "messages") {
      await require("./test_messages.cjs")({login,url,button,click,item,title,close});
      assert.deepEqual(errors, []);
      return;
    }
    if (process.env.OPS_TEST_MFA === "patrol") {
      await require(process.env.OPS_TEST_DUTY==="closure"?"./test_duty_closure.cjs":process.env.OPS_TEST_DUTY?"./test_duty.cjs":"./test_patrol.cjs")({browser,errors,login,url,button,click,item,title,close,accounts});
      assert.deepEqual(errors, []);
      return;
    }
    if (process.env.OPS_TEST_MFA === "organizations") {
      await require("./test_organizations.cjs")({browser,errors,login,url,button,click,item,title,close,accounts});
      assert.deepEqual(errors, []);
      return;
    }
    if (process.env.OPS_TEST_MFA === "signin") {
      await require("./test_signin.cjs")({browser,errors,login,url,button,click,item,title,close,accounts});
      assert.deepEqual(errors, []);
      return;
    }
    if (process.env.OPS_TEST_MFA === "guide") {
      await require("./test_inspection.cjs")({login,url,button,click,item,title,close,accounts});
      assert.deepEqual(errors, []);
      return;
    }
    if (process.env.OPS_TEST_MFA) {
      await require("./test_mfa.cjs")({login,url,button,click,item,title,close,accounts});
      assert.deepEqual(errors, []);
      return;
    }
    if (gatewayKey) {
      await require("./test_workbench.cjs")({login,url,button,click,item,title,close,root,gatewayKey,pair});
      assert.deepEqual(errors, []);
      return;
    }
    const admin = await login("admin");
    const open = async (name) => {
      await admin.locator("nav button").filter({ hasText: name }).click();
      await admin.locator("#heading").filter({ hasText: name }).waitFor();
    };
    const fill = (key, value) => item(admin, key).fill(value);
    const submit = async (ticket, note) => {
      await fill("ticket", ticket);
      await fill("reason", note);
      await click(admin, "提交申请");
      await title(admin, "待审批");
      assert.equal(await button(admin, "批准").count(), 0);
      const id = await admin
        .locator("#fields dt")
        .filter({ hasText: "申请编号" })
        .locator("+ dd")
        .textContent();
      assert.match(id, /^[a-z0-9_-]{1,64}$/i);
      return url + "#approvals/" + id;
    };
    const decide = async (p, decision, reason) => {
      await title(p, "待审批");
      await item(p, "reason").fill(reason);
      await click(p, decision);
      await title(p, decision === "批准" ? "待执行" : "已拒绝");
      assert.equal(await button(p, "执行变更").count(), 0);
      await close(p);
      await click(admin, "刷新进度");
      await title(admin, decision === "批准" ? "待执行" : "已拒绝");
      assert.ok((await admin.locator("#fields").innerText()).includes(reason));
    };
    await open("设备分组");
    await click(admin, "新建分组", "#actions");
    await fill("group_id", "west");
    await fill("name", "西区仓库");
    await click(admin, "创建");
    await admin.locator("tbody tr").filter({ hasText: "西区仓库" }).getByText("登记设备").click();
    assert.equal(await item(admin, "group_id").inputValue(), "west");
    await close(admin);
    await admin.reload();
    await admin.locator("#heading").filter({ hasText: "设备台账" }).waitFor();
    await admin.goBack();
    await admin.locator("#heading").filter({ hasText: "设备分组" }).waitFor();
    console.log("PASS group to registration, reload and back");

    await open("告警规则");
    await click(admin, "新建规则", "#actions");
    await fill("rule_id", "custom_demo_cpu");
    await fill("high", "87");
    const first = await submit("TEST-R-102", "试点阈值调整");
    await admin.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await click(admin, "复制申请链接");
    await admin.getByText(/已复制。接收人/).waitFor();
    assert.equal(await admin.evaluate(() => navigator.clipboard.readText()), first);
    const observer = await login("observer", first);
    await observer.locator("#notice").filter({ hasText: "无权查看" }).waitFor();
    assert.equal(await observer.locator("#sheet").isVisible(), false);
    assert.ok(!(await observer.locator("main").innerText()).includes("TEST-R-102"));
    const reviewer = await login("review", first, 390);
    await title(reviewer, "待审批");
    assert.ok(await reviewer.locator("#sheet").evaluate((el) => el.scrollWidth <= el.clientWidth));
    for (const [width, height] of [[1280,720], [390,740], [320,480], [740,360]]) {
      await reviewer.setViewportSize({width,height});
      const layout = await reviewer.evaluate(() => {
        const body = document.getElementById("sheetBody");
        const dialog = document.getElementById("sheet");
        const elements = Array.from(dialog.querySelectorAll("#caption, .decisionNote input, #submitbar button"));
        const positions = () => elements.map(e => {
          const b=e.getBoundingClientRect();
          return [b.x,b.y,b.right,b.bottom];
        });
        body.scrollTop=0;
        const top = positions();
        body.scrollTop=body.scrollHeight;
        const bottom = positions();
        body.scrollTop=0;
        return {top,bottom,bodyHeight:body.clientHeight, overflow:body.scrollWidth-body.clientWidth,
          clipped:dialog.scrollHeight-dialog.clientHeight};
      });
      assert.ok(layout.top.length>=4);
      assert.deepEqual(layout.top,layout.bottom);
      assert.ok(layout.bodyHeight>=80 && layout.overflow<=1 && layout.clipped<=1, JSON.stringify(layout));
      assert.ok(layout.top.every(([l,t,r,b])=>l>=0 && t>=0 && r<=width && b<=height));
      if (process.env.DIALOG_PROOF_DIR)
        await reviewer.screenshot({path:path.join(process.env.DIALOG_PROOF_DIR,"review-"+width+".png")});
    }
    await reviewer.setViewportSize({width:390,height:740});
    await item(reviewer,"reason").fill("回车不能代替明确的审批决定");
    await item(reviewer,"reason").press("Enter");
    assert.equal(await button(reviewer,"批准").count(),1);
    console.log("PASS pinned opinion, decision controls, independent content scrolling and Enter guard");
    await decide(reviewer, "拒绝", "按试点基线调整为 88%");
    await click(admin, "重新申请");
    for (const [key, value] of Object.entries({
      rule_id: "custom_demo_cpu",
      high: "87",
      ticket: "TEST-R-102",
      reason: "试点阈值调整",
    }))
      assert.equal(await item(admin, key).inputValue(), value);
    await fill("high", "88");
    const second = await submit("TEST-R-102", "试点阈值调整");
    assert.notEqual(first, second);
    await reviewer.goto(second);
    await decide(reviewer, "批准", "复核通过");
    let writes = 0;
    admin.on("request", (r) => {
      if (r.method() === "POST" && r.url().endsWith("/alert-rules")) writes++;
    });
    await admin.route("**/api/v1/me", (r) => r.abort(), { times: 1 });
    await click(admin, "执行变更");
    await admin.locator("#notice").filter({ hasText: "请勿重复提交" }).waitFor();
    await click(admin, "立即重试", "#reconnect");
    await title(admin, "已执行");
    await click(admin, "查看告警规则");
    assert.equal(writes, 1);
    assert.equal(await admin.locator("tbody tr").count(), 1);
    assert.match(await admin.locator("tbody").innerText(), /88%/);
    await click(admin, "审批记录", "tbody");
    assert.ok(
      second.endsWith(
        await admin.locator("#fields dt").filter({ hasText: "申请编号" }).locator("+ dd").textContent(),
      ),
    );
    await close(admin);
    await click(admin, "全部申请 2", "#requests");
    assert.equal(await admin.locator("tbody tr").count(), 2);
    console.log("PASS scoped links, independent review, retry, one write after reconnect, exact result");

    await open("维护窗口");
    await click(admin, "申请维护", "#actions");
    await item(admin, "rule").selectOption("cpu_high");
    const windowLink = await submit("TEST-W-101", "隔离演练");
    await reviewer.goto(windowLink);
    await decide(reviewer, "批准", "同意 CPU 维护");
    await close(admin);
    await click(admin, "执行", "#requests");
    await click(admin, "执行变更");
    await click(admin, "查看维护窗口");
    await click(admin, "提前结束", "tbody");
    await fill("reason", "验证结束");
    await click(admin, "结束维护");
    await admin.locator("tbody").filter({ hasText: "已取消" }).waitFor();
    await click(admin, "审批记录", "tbody");
    assert.match(await admin.locator("#sheet").innerText(), /TEST-W-101/);
    await close(admin);
    console.log("PASS maintenance request to window, cancellation and reverse lookup");

    await open("通知设置");
    await admin.locator("tbody tr").filter({ hasText: "north" }).getByText("安排值班").click();
    await item(admin, "user_id").selectOption("duty");
    const shiftLink = await submit("TEST-S-103", "排班复核");
    await reviewer.goto(shiftLink);
    await decide(reviewer, "批准", "排班通过");
    await click(admin, "执行变更");
    await click(admin, "查看值班排班");
    await click(admin, "申请取消", "tbody");
    await submit("TEST-S-104", "计划调整");
    await click(admin, "撤回审批");
    await fill("reason", "保留值班");
    await click(admin, "确认撤回");
    await title(admin, "已撤销");
    assert.match(await admin.locator("#sheet").innerText(), /保留值班/);
    await click(admin, "重新申请");
    await title(admin, "申请取消排班");
    assert.match(await admin.locator("#sheet").innerText(), /duty/);
    await close(admin);
    console.log("PASS routing to eligible duty shift, revoke and retry cancellation");

    await open("用户管理");
    await admin.locator("tbody tr").filter({ hasText: "review" }).getByText("申请授权").click();
    assert.ok(await button(admin, "提交申请").isDisabled());
    assert.match(await admin.locator("#sheet").innerText(), /缺少独立审批人/);
    await item(admin, "user_id").selectOption("observer");
    assert.ok(await button(admin, "提交申请").isEnabled());
    await close(admin);
    console.log("PASS sole approver cannot review own grant, selecting another recipient restores the form");
    await admin.locator("tbody tr").filter({ hasText: "observer" }).getByText("申请授权").click();
    await item(admin, "role").selectOption("operator");
    await item(admin, "scope").selectOption("group:west");
    const grantLink = await submit("TEST-B-105", "西区临时值班");
    await reviewer.goto(grantLink);
    await decide(reviewer, "批准", "仅本组");
    await click(admin, "执行变更");
    await click(admin, "查看角色授权");
    assert.match(await admin.locator("tbody").innerText(), /西区仓库/);
    await click(admin, "撤销", "tbody");
    await fill("reason", "结束值班");
    await click(admin, "确认撤销");
    await admin.locator("tbody").filter({ hasText: "已撤销" }).waitFor();
    await click(admin, "用户", "tbody");
    await title(admin, "管理用户");
    assert.match(await admin.locator("#sheet").innerText(), /observer/);
    await close(admin);
    console.log("PASS user to scoped grant, execution, revoke and return to user");

    await open("升级与回退");
    await click(admin, "申请发布", "#actions");
    await title(admin, "申请灰度发布");
    assert.ok(await button(admin, "提交申请").isDisabled());
    await click(admin, "新建配置");
    await fill("config_id", "health_check");
    await click(admin, "保存版本");
    await admin.locator("tbody tr").filter({ hasText: "health_check" }).getByText("申请发布").click();
    assert.equal(await item(admin, "mode").inputValue(), "manual");
    assert.equal(await item(admin, "mode").locator('option[value="auto"]').count(), 0);
    assert.notEqual(await item(admin, "config").inputValue(), "keep");
    assert.ok(await button(admin, "提交申请").isEnabled());
    await item(admin, "config").selectOption("keep");
    assert.ok(await button(admin, "提交申请").isDisabled());
    await close(admin);
    console.log("PASS no signed upgrade, create config, explicit manual release, prevent empty plans");
    await open("远程运维");
    await click(admin,"运维详情","tbody");
    assert.equal(await button(admin,"申请诊断会话").count(),0);
    await close(admin);
    const operator = await login("duty",url+"#remote");
    await operator.locator("#heading").filter({hasText:"远程运维"}).waitFor();
    await click(operator,"服务启停","tbody");
    await title(operator,"服务启停");
    assert.equal(await button(operator,"申请现场停服").count(),0);
    await close(operator);
    await click(operator,"设备台账","nav");
    await click(operator,"远程运维","tbody");
    await title(operator,"远程运维");
    // The first complete CPU/memory window may still be in flight.
    for (let n=0;n<45 && !await button(operator,"申请诊断会话").count();n++) {
      await operator.waitForTimeout(1500);
      await click(operator,"刷新");
    }
    await click(operator,"申请诊断会话");
    await item(operator,"ticket").fill("TEST-REMOTE-106");
    await item(operator,"reason").fill("只读诊断回放");
    await click(operator,"提交授权申请");
    await title(operator,"待审批");
    const session = await operator.locator("#fields dt").filter({hasText:"申请编号"}).locator("+ dd").textContent();
    await reviewer.goto(url+"#approvals/"+session);
    await title(reviewer,"待审批");
    await item(reviewer,"reason").fill("批准本次限时诊断");
    await click(reviewer,"批准");
    await title(reviewer,"已授权");
    await click(reviewer,"进入会话");
    await title(reviewer,"远程会话");
    assert.equal(await button(reviewer,"设备概况").count(),0);
    await click(operator,"刷新进度");
    await click(operator,"进入会话");
    await title(operator,"远程会话");
    for(const action of ["设备概况","性能指标","探针状态"]) {
      await click(operator,action);
      await operator.locator(".remoteConsole").filter({hasText:action}).waitFor();
    }
    await click(operator,"报告文件");
    await click(operator,"预览 TXT");
    await operator.locator(".remoteConsole:visible").filter({hasText:"探针状态"}).waitFor();
    const download = operator.waitForEvent("download");
    await click(operator,"下载 JSON");
    const file = await download;
    assert.equal(file.suggestedFilename(),"session-"+session+".json");
    const report=JSON.parse(fs.readFileSync(await file.path(),"utf8"));
    assert.equal(report.events.at(-1).action,"remote_export");
    assert.equal(report.events.filter(e=>e.action==="remote_event").length,3);
    await click(operator,"审计回放");
    await click(operator,"下一步");
    await operator.locator("#sheetBody strong").filter({hasText:"事件 2 /"}).waitFor();
    await click(operator,"播放");
    await click(operator,"暂停");
    await click(operator,"结束授权");
    await item(operator,"reason").fill("验收完成");
    await click(operator,"确认结束");
    await title(operator,"已结束");
    await click(operator,"审计回放");
    await title(operator,"远程会话");
    await click(operator,"诊断终端");
    await operator.locator("#sheetBody").filter({hasText:"当前仅可查阅历史"}).waitFor();
    assert.equal(await button(operator,"设备概况").count(),0);
    console.log("PASS remote desk, device shortcut, scoped session, diagnostics, export, playback and close");
    assert.deepEqual(errors, []);
  } finally {
    if (browser) await browser.close();
    server.kill("SIGINT");
    await stopped;
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
