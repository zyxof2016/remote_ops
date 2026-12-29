// Disposable accounts and a per-test signing key. The fixture never opens a terminal.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");
const encode = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
module.exports = async function ({
  login,p,reviewer,audit,button,click,item,title,close,call,url,origin,gatewayKey,pair,station,
}) {
  const shot = async (page,name) => {
    if (process.env.OPS_AUDIT_SHOTS)
      await page.screenshot({path:process.env.OPS_AUDIT_SHOTS+"/"+name+".png", animations:"disabled"});
  };
  const admin = await login("admin");
  const catalog = (await call(p,"/workbench")).data;
  const route = catalog.providers.find((r)=>r.host_access);
  assert.equal(route.id,"second");
  assert.equal(route.host_access.role,"diagnose");
  assert.equal((await call(audit,"/workbench")).data.providers.length,0);
  assert(!JSON.stringify(catalog).includes("public_key"));
  await click(p,"主机终端","#opsSummary");
  await title(p,"网关接入检查");
  assert.equal(await button(p,"配置身份映射").count(),0);
  await shot(p,"01-device");
  await click(p,"申请主机终端");
  await title(p,"申请主机终端");
  await item(p,"ticket").fill("QA-HOST-01");
  await item(p,"reason").fill("独立网关接口验收 · 临时环境合成回执，无主机连接");
  await shot(p,"02-plan");
  await click(p,"提交申请");
  await title(p,"待审批");
  const id = await p.locator("#fields dt").filter({hasText:"申请编号"}).locator("+ dd").textContent();
  const path = "/approvals/"+id, session = "/remote-sessions/"+id;
  const op = (who,action,more={})=>call(who,session+"/work",{action,...more});
  const info = (await call(p,path)).data;
  assert.equal(info.parameters.dual_review,true);
  assert.deepEqual(info.parameters.host_access,route.host_access);
  assert.equal(info.parameters.minutes,5);
  await reviewer.goto(url+"#approvals/"+id);
  await title(reviewer,"待审批");
  await item(reviewer,"reason").fill("限定临时环境的个人映射");
  await click(reviewer,"批准");
  await title(reviewer,"待复核");
  assert.equal((await op(p,"join")).status,409);
  await admin.goto(url+"#approvals/"+id);
  await title(admin,"待复核");
  await shot(admin,"03-review");
  await item(admin,"reason").fill("复核单次交接和录像策略");
  await click(admin,"批准");
  await title(admin,"已授权");
  await click(p,"刷新进度");
  await title(p,"已授权");
  await click(p,"进入会话");
  await station("开始会话");
  await station("主机终端");
  assert.equal(await button(p,"文件交付","#station").count(),0);
  assert.equal((await op(p,"inspect")).status,403);
  await station("申请终端交接");
  const link=new URL(await p.locator('#sheet a[target="_blank"]').getAttribute("href"));
  assert.equal(link.origin,"https://second.invalid");
  await close(p);
  const launch=Object.fromEntries(new URLSearchParams(link.hash.slice(1)));
  const rec="rec_qa01", secret=sha("second/"+gatewayKey);
  const now=()=>Math.floor(Date.now()/1000);
  const sign=(event,override={},key=pair.privateKey)=>{
    const claims={iss:link.origin,aud:"remote-ops:host:v1",sub:"duty@example.test",iat:now(),exp:now()+55,
      org_id:"org_01",provider:"second",approval_id:id,device_id:launch.device_id,deployment_id:launch.deployment_id,
      actor:"duty",login:"diag",role:"diagnose",ticket_sha256:sha(launch.token),recording_id:rec,event,...override};
    const data=encode({alg:"EdDSA",typ:"JWT"})+"."+encode(claims);
    return data+"."+crypto.sign(null,Buffer.from(data),key).toString("base64url");
  };
  const send=async(action,proof,headers={})=>{
    const res=await fetch(origin+"/api/v1/workbench/exchange",{method:"POST",
      headers:{"Content-Type":"application/json","X-Ops-Gateway":secret,...headers},
      body:JSON.stringify({...launch,actor:"duty",action,recording_id:rec,proof})});
    const data=await res.json();
    return {status:res.status,code:data.code,accepted:data.accepted,until:data.valid_until,duplicate:data.duplicate};
  };
  const redeem={action:"redeem",mfa_at:now(),factor:"webauthn",recording_ready:true};
  for(const proof of [undefined,sign(redeem,{},crypto.generateKeyPairSync("ed25519").privateKey),
    sign({...redeem,factor:"password"}),sign({...redeem,mfa_at:now()-120}),sign({...redeem,recording_ready:false}),
    ...[{sub:"other"},{actor:"review"},{role:"admin"},{login:"root"},{deployment_id:"other"},
      {recording_id:"other"},{approval_id:"other"},{exp:now()-1},{iss:"https://other.invalid"},
      {ticket_sha256:"0".repeat(64)},{aud:"other"}].map((c)=>sign(redeem,c))])
      assert.equal((await send("redeem",proof)).status,403);
  const valid=sign({...redeem,mfa_at:now()});
  assert.equal((await send("redeem",valid,{Origin:origin})).status,403);
  const result=await send("redeem",valid);
  assert.equal(result.status,200,JSON.stringify(result));
  assert(Date.parse(result.until)<=Date.now()+5100);
  assert.equal((await send("redeem",valid)).status,403);
  assert.equal((await send("authorize")).status,200);
  console.log("PASS mandatory signed MFA, personal scope, role, approval, recording readiness, single-use and lease");
  await station("刷新会话");
  await p.locator("#station").getByText("网关已签名确认 WebAuthn").waitFor();
  await shot(p,"04-mfa");
  const end={action:"disconnected",reason:"revoked",ended_at:now()};
  const archive={action:"recorded",complete:true,bytes:1234,sha256:sha("fixture")};
  assert.equal((await send("disconnected",sign(end))).status,403);
  assert.equal((await send("recorded",sign(archive))).status,409);
  assert.equal((await call(audit,path+"/revoke",{reason:"不可撤权"})).status,403);
  await close(reviewer);
  await reviewer.goto(url+"#remote");
  await reviewer.locator("#actions button").filter({hasText:"在线会话"}).click();
  await click(reviewer,"结束授权");
  await item(reviewer,"reason").fill("验收在线撤权与回执核验");
  await click(reviewer,"确认结束");
  await title(reviewer,"已结束");
  assert.equal((await send("authorize")).status,409);
  assert.equal((await op(p,"join")).status,409);
  const pending=async()=> (await call(reviewer,"/workbench")).data.host_pending;
  assert.deepEqual((await pending()).map((r)=>[r.revoked,r.reason]),[[true,null]]);
  await close(reviewer);
  await reviewer.locator("#actions button").filter({hasText:"在线会话"}).click();
  await button(reviewer,"查看回执").waitFor();
  await shot(reviewer,"05-pending");
  await click(reviewer,"查看回执");
  await reviewer.locator("#station").getByText("尚未确认断开",{exact:true}).waitFor();
  await reviewer.locator("#station .workTime").filter({hasText:"待断开回执"}).waitFor();
  await shot(reviewer,"06-revoked");
  end.ended_at=now();
  assert.equal((await send("disconnected",sign(end))).status,200);
  assert.equal((await send("disconnected",sign(end))).duplicate,true);
  assert.equal((await send("disconnected",sign({...end,reason:"user_exit"}))).status,409);
  assert.equal((await pending())[0].reason,"revoked");
  assert.equal((await op(audit,"recording")).status,409);
  assert.equal((await send("recorded",sign({...archive,complete:false}))).status,403);
  assert.equal((await send("recorded",sign({...archive,bytes:0}))).status,403);
  await station("刷新会话");
  await station("审计回放");
  await p.locator("#station").getByText(/网关确认因撤权断开/).first().waitFor();
  assert.equal(await button(p,"打开网关录像","#station").count(),0);
  await shot(p,"07-ended");
  assert.equal((await send("recorded",sign(archive))).status,200);
  assert.equal((await send("recorded",sign(archive))).duplicate,true);
  assert.equal((await send("recorded",sign({...archive,sha256:sha("other")}))).status,409);
  assert.deepEqual(await pending(),[]);
  assert.equal((await send("authorize")).status,403);
  assert.deepEqual((await op(audit,"recording")).data.archive,archive);
  await station("刷新会话");
  await button(p,"打开网关录像","#station").waitFor();
  await shot(p,"08-archive");
  await station("打开网关录像");
  await title(p,"网关录像");
  assert.equal(await p.locator("#sheet a[target=_blank]").getAttribute("href"),link.origin+"/recordings/"+rec);
  const log=(await call(audit,session+"/events")).data;
  assert.equal(log.events.filter((e)=>e.details.kind==="recording").length,2);
  for (const k of ["redeem","disconnected","recorded"])
    assert.equal(log.events.filter((e)=>e.details.kind===k).length,1);
  for(const secretText of [valid,launch.token,sha(launch.token),secret])assert(!JSON.stringify(log).includes(secretText));
  console.log("PASS revocation blocks renewal, pending evidence, disconnect, archive integrity, safe retries, scoped replay link");
};
