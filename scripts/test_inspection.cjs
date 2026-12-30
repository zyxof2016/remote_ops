// OPS_TEST_MFA=guide node scripts/test_console_flow.cjs — disposable loopback fixture only.
const assert = require("node:assert/strict");
const {authenticator} = require("./test_mfa.cjs");

module.exports = async ({login, url, button, click, item, title, close, accounts}) => {
  const p = await login("admin",url+"#remote");
  const reviewer = await login("review");
  const focus = "#opsSummary";
  const station = label => click(p,label,"#station");
  const shot = async (page,name) => {
    if (process.env.OPS_AUDIT_SHOTS) await page.screenshot({
      path:process.env.OPS_AUDIT_SHOTS+"/"+name+".png",animations:"disabled"
    });
  };
  const fit = async (page,selector) => {
    assert(await page.locator(selector).evaluate(el => el.scrollWidth <= el.clientWidth + 1),selector);
  };
  const id = page => page.locator("#fields dt").filter({hasText:"申请编号"}).locator("+ dd").textContent();
  async function approve(key, name) {
    await reviewer.goto(url+"#approvals/"+key);
    await title(reviewer,"待审批");
    await item(reviewer,"reason").fill("已核实账号、设备部署与只读范围");
    await shot(reviewer,name);
    await click(reviewer,"批准");
    await title(reviewer,name==="02-scope-review"?"已执行":"已授权");
    await close(reviewer);
  }
  await button(p,"申请巡检资格",focus).waitFor();
  assert.equal(await button(p,"申请巡检",focus).count(),0);
  // The agent must publish its first complete sample before maintenance is available.
  for (let i=0;i<45;i++) {
    if (await p.evaluate(async()=>{await refresh();return devices.some(remoteReady)})) break;
    await p.waitForTimeout(2500);
  }
  await click(p,"新建计划","tbody");
  await title(p,"新建维护计划");
  await click(p,"受控巡检（需审批）");
  await p.goto(url+"#devices");
  await click(p,"远程运维","tbody");await title(p,"远程运维");await click(p,"受控巡检（需审批）");
  assert(p.url().includes("#inspect/"));
  await p.reload();
  await button(p,"申请巡检资格",focus).waitFor();
  await shot(p,"00-home");
  await p.setViewportSize({width:390,height:844});
  await fit(p,".inspectSteps");
  await fit(p,"#opsSummary");
  await shot(p,"00-mobile");
  await p.setViewportSize({width:1340,height:900});
  await click(p,"申请巡检资格",focus);
  assert.match(await item(p,"ticket").inputValue(),/^SCOPE-/);
  assert(await item(p,"ticket").evaluate(x=>x.readOnly));
  assert.equal(await item(p,"device_id").count(),0);
  await item(p,"reason").fill("本人申请本次部署的基础巡检资格");
  await shot(p,"01-scope");
  const submitted = p.waitForRequest(r=>r.url().endsWith("/approvals")&&r.method()==="POST");
  await click(p,"提交资格申请");
  await title(p,"待审批");
  const body = (await submitted).postDataJSON();
  assert.equal(body.action,"inspect_grant");
  assert.deepEqual(body.parameters,{user_id:"admin"});
  assert.equal(body.targets.length,1);
  assert.equal(await p.evaluate(async b=>{
    try { await api("/approvals",b); } catch(e) { return e.status; }
  },body),409);
  const scope = await id(p);
  await close(p);
  await p.reload();
  await click(p,"查看资格申请",focus);
  assert.equal(await id(p),scope);
  await approve(scope,"02-scope-review");
  // No manual refresh, navigation, or approval by the beneficiary.
  await title(p,"已执行");
  await shot(p,"02-approved");
  await close(p);
  console.log("PASS guide entry, fixed asset, duplicate rejection, pending resume and independent approval");
  for (let i=0;i<45;i++) {
    if (await p.evaluate(async()=>{await refresh();return devices.some(inspectionReady)})) break;
    await p.waitForTimeout(2500);
  }
  await click(p,"绑定巡检动态码",focus);
  await item(p,"password").fill(accounts.admin);
  await click(p,"下一步");
  await title(p,"绑定验证器");
  const next = authenticator(await p.locator(".factorManual code").textContent());
  await item(p,"code").fill(await next());
  await click(p,"确认绑定");
  await p.locator("#sheet").waitFor({state:"hidden"});
  await click(p,"申请受控巡检",focus);
  await item(p,"reason").fill("核对 Agent 快照，完成后撤销临时资格");
  assert.match(await item(p,"ticket").inputValue(),/^CHECK-/);
  assert.equal(await item(p,"inspection_level").inputValue(),"routine");
  await shot(p,"03-request");
  await click(p,"提交巡检申请");
  await title(p,"待审批");
  const key = await id(p);
  await approve(key,"04-review");
  await title(p,"已授权");
  await shot(p,"04-approved");
  await click(p,"进入会话");
  await station("开始会话");
  await title(p,"验证本人身份");
  await shot(p,"05-mfa");
  await item(p,"code").fill(await next());
  await click(p,"验证并进入");
  await button(p,"执行巡检","#station").waitFor();
  await shot(p,"05-authorized");
  await station("执行巡检");
  await button(p,"重新巡检","#station").waitFor();
  await shot(p,"06-snapshot");
  await p.setViewportSize({width:390,height:844});
  await fit(p,"#station");await fit(p,".inspectSteps:visible");
  await shot(p,"06-mobile");
  await p.setViewportSize({width:1340,height:900});
  console.log("PASS binding returns to the selected asset, automatic approval progress, TOTP then snapshot");
  await station("撤销巡检资格");
  await item(p,"reason").fill("本次只读试点验收结束");
  await shot(p,"07-remove");
  await click(p,"确认撤销");
  await button(p,"查看审计回放","#station").waitFor();
  assert.equal(await button(p,"重新巡检","#station").count(),0);
  assert.equal(await button(p,"开始会话","#station").count(),0);
  await shot(p,"08-closed");
  await station("查看审计回放");
  await station("下一步");
  await shot(p,"09-replay");
  const audit = await p.evaluate(async key => {
    const path = "/remote-sessions/"+key;
    const data = await api(path+"/events");
    const denied=[];
    for(const action of ["join","pulse","inspect"]){
      try {await api(path+"/work",{action});}catch(e){denied.push(e.status);}
    }
    return {events:data.events.map(e=>[e.details.event_no,e.details.kind||e.action,e.details.result?.room_cleared]),
      devices:(await api("/auth/mfa")).devices.length, denied, plan:data.session.parameters.actions};
  },key);
  assert.deepEqual(audit.plan,["inspection"]);
  assert.deepEqual(audit.denied,[409,409,409]);
  assert.equal(audit.devices,0);
  assert.deepEqual(audit.events.map(x=>x[0]),[1,2,3,4,5,6,7]);
  assert.deepEqual(audit.events.map(x=>x[1]),["request_approval","review","join","inspect","inspection_closed","revoke_approval","playback"]);
  assert.equal(audit.events[4][2],true);
  await station("返回列表");
  await button(p,"申请巡检资格",focus).waitFor();
  await p.goto(url+"#inspect/unknown_device");
  await p.locator("#opsSummary .guide").waitFor();
  assert.equal(await button(p,"申请巡检资格",focus).count(),0);
  console.log("PASS in-session removal, no re-entry, audit playback, 7 ordered events and clean return");
};
