// Only the local, disposable observer in demo.py. No user OTP or production data.
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function authenticator(base32) {
  const bits=Array.from(base32, c=>"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5,"0")).join("");
  const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));
  let used=0;
  return async()=>{
    while(Math.floor(Date.now()/30000)<=used) await wait(500);
    used=Math.floor(Date.now()/30000);
    const input=Buffer.alloc(8);
    input.writeBigUInt64BE(BigInt(used));
    const tag=crypto.createHmac("sha1",key).update(input).digest();
    return String((tag.readUInt32BE(tag[19]&15)&0x7fffffff)%1000000).padStart(6,"0");
  };
}
module.exports=async ({login,url,button,click,item,title,close,accounts})=>{
  const p=await login("observer",url+"#remote");
  const reviewer=await login("review");
  const call=(page,path,data)=>page.evaluate(async({path,data})=>{
    const init={method:data?"POST":"GET",headers:{"Content-Type":"application/json",
      "X-CSRF-Token":csrf,"Idempotency-Key":crypto.randomUUID()},body:JSON.stringify(data)};
    const r=await fetch("/api/v1"+path,init);
    return {status:r.status,body:await r.json()};
  },{path,data});
  const shot=async(page,name)=>{
    if(process.env.OPS_AUDIT_SHOTS)await page.screenshot({path:process.env.OPS_AUDIT_SHOTS+"/"+name+".png",animations:"disabled"});
  };
  const nav="#opsSummary";
  const station=(label)=>click(p,label,"#station");
  const info=await call(p,"/auth/mfa");
  assert.equal(info.body.enabled,false);
  assert.equal(info.body.devices.length,1);
  const d=(await call(p,"/devices")).body.items[0];
  const request={action:"remote_session",targets:[{device_id:d.device_id,device_version:d.version,deployment_id:d.deployment_id}],
    reason:"临时测试",ticket:"MFA-TEST",parameters:{purpose:"workbench",actions:["inspection"],inspection_level:"routine",
    starts_at:new Date().toISOString(),minutes:15},authorized_until:new Date(Date.now()+3600000).toISOString()};
  request.redeem_by=request.authorized_until;
  assert.equal((await call(p,"/approvals",request)).status,403);
  await click(p,"个人安全","header");
  await item(p,"password").fill(accounts.observer);
  await click(p,"下一步");
  await title(p,"绑定验证器");
  const seed=await p.locator(".factorManual code").textContent();
  assert(seed.length===32);
  const next=authenticator(seed);
  const first=await next();
  await item(p,"code").fill(first);
  await click(p,"确认绑定");
  await p.locator("#sheet").waitFor({state:"hidden"});
  assert.equal((await call(p,"/auth/mfa")).body.enabled,true);
  await p.setViewportSize({width:390,height:844});
  await click(p,"个人安全","header");
  await title(p,"个人安全");
  assert(await p.locator("#sheet").evaluate(x=>x.scrollWidth<=x.clientWidth));
  await shot(p,"00-bound");
  await close(p);
  await p.setViewportSize({width:1340,height:900});
  const loginRequest={org_id:"org_01",user_id:"observer",password:accounts.observer};
  assert.equal((await call(p,"/auth/login",loginRequest)).body.code,"mfa_required");
  assert.equal((await call(p,"/auth/login",{...loginRequest,code:first})).body.code,"mfa_invalid");
  console.log("PASS local enrollment, unbound refusal, password alone denied and used code rejected");
  for(const extra of [{actions:["inspection","terminal"]},{minutes:30},{factor_at:new Date().toISOString()}]){
    assert.equal((await call(p,"/approvals",{...request,parameters:{...request.parameters,...extra}})).status,422);
  }
  assert.equal((await call(p,"/approvals",{...request,parameters:{purpose:"diagnose"}})).status,403);
  await button(p,"申请受控巡检",nav).waitFor({timeout:90000});
  await shot(p,"01-ready");
  await click(p,"申请受控巡检",nav);
  await item(p,"reason").fill("只读巡检 · 验证审批、动态码与在线撤权");
  await shot(p,"02-request");
  await click(p,"提交巡检申请");
  await title(p,"待审批");
  const id=await p.locator("#fields dt").filter({hasText:"申请编号"}).locator("+ dd").textContent();
  const path="/approvals/"+id, work="/remote-sessions/"+id+"/work", events="/remote-sessions/"+id+"/events";
  await reviewer.goto(url+"#approvals/"+id);
  await title(reviewer,"待审批");
  await shot(reviewer,"03-review");
  await item(reviewer,"reason").fill("同意本次只读巡检");
  await click(reviewer,"批准");
  await title(reviewer,"已授权");
  assert.equal((await call(p,work,{action:"join"})).status,403);
  assert.equal((await call(p,work,{action:"join",code:first})).status,403);
  await click(p,"刷新进度");
  await title(p,"已授权");
  await click(p,"进入会话");
  await station("开始会话");
  await title(p,"验证本人身份");
  await shot(p,"04-step");
  const joinCode=await next();
  await item(p,"code").fill(joinCode);
  await click(p,"验证并进入");
  await station("执行巡检");
  await button(p,"重新巡检","#station").waitFor();
  assert.equal((await call(p,work,{action:"join",code:joinCode})).status,403);
  assert.equal((await call(p,events,{kind:"metrics"})).status,403);
  assert.equal((await call(reviewer,work,{action:"inspect"})).status,403);
  await shot(p,"05-result");
  console.log("PASS scoped viewer, exact scope, required step-up, one use and read-only snapshot");
  await close(reviewer);
  await reviewer.goto(url+"#remote");
  await reviewer.locator("#actions button").filter({hasText:"在线会话"}).click();
  await click(reviewer,"结束授权");
  await item(reviewer,"reason").fill("立即结束只读授权");
  await click(reviewer,"确认结束");
  await title(reviewer,"已结束");
  for(const action of ["join","pulse","inspect"])assert.equal((await call(p,work,{action})).status,409);
  await button(p,"重新巡检","#station").waitFor({state:"detached"});
  await station("审计回放");
  await station("下一步");
  await shot(p,"06-audit");
  const log=JSON.stringify((await call(p,events)).body);
  for(const item of [seed,joinCode,first])assert(!log.includes('"'+item+'"'));
  for(const item of ["inspection_closed","revoke_approval","inspect","join","totp","playback","mfa_denied"])assert(log.includes(item));
  assert.equal((await call(p,"/workbench")).body.items.length,0);
  console.log("PASS active revocation, renewal blocked, automatic UI close and audit playback without OTP or seed");
  const ext=await call(p,"/approvals",{...request,ticket:"MFA-EXTENDED",
    parameters:{...request.parameters,minutes:5,inspection_level:"extended",dual_review:false,
    actions:["inspection","overview","metrics","services"]}});
  assert.equal(ext.status,201);
  assert.equal(ext.body.parameters.dual_review,true);
  const extId=ext.body.approval_id;
  await reviewer.goto(url+"#approvals/"+extId);
  await title(reviewer,"待审批");
  await item(reviewer,"reason").fill("第一次审核");
  await click(reviewer,"批准");
  await title(reviewer,"待复核");
  assert.equal((await call(p,"/remote-sessions/"+extId+"/work",{action:"join"})).status,409);
  const admin=await login("admin",url+"#approvals/"+extId);
  await title(admin,"待复核");
  await item(admin,"reason").fill("独立复核");
  await click(admin,"批准");
  await title(admin,"已授权");
  await click(p,"退出","header");
  await p.locator("#signin").waitFor();
  for (const [k,v] of Object.entries({...loginRequest,code:await next()}))await p.locator('#login [name="'+k+'"]').fill(v);
  await click(p,"登录","#login");
  await p.locator("#app").waitFor();
  console.log("PASS forced dual approval and new login with password plus native TOTP");
};
