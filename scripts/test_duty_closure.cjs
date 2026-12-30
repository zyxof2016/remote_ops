// OPS_TEST_MFA=patrol OPS_TEST_DUTY=closure node scripts/test_console_flow.cjs
// Wait for the real preview deadline and a new Agent heartbeat. No clock or data changes.
"use strict";
const assert=require('node:assert/strict');
module.exports=async ({login,url,click,item,title,close,button})=>{
 const p=await login('admin',url);p.setDefaultTimeout(17500);await p.setViewportSize({width:1366,height:768});
 const shot=n=>process.env.OPS_AUDIT_SHOTS&&p.screenshot({path:process.env.OPS_AUDIT_SHOTS+'/duty-'+n+'.png',animations:'disabled'});
 const go=key=>click(p,key,'nav');
 const ready=async()=>{await p.locator("#sheet").waitFor({state:"hidden"});await p.locator("#app:not([inert])").waitFor();};
 async function waitAge(min,max){
  for(let i=0;i<82;i++){
   const age=await p.evaluate(async()=>{const id=devices.find(d=>d.asset_code==='pump-01').device_id;const d=await api('/devices/'+id);return (Date.parse((await api('/duty-board')).now)-Date.parse(d.heartbeat_at))/1000});
   if(min<=age&&age<=max)return;
   await p.waitForTimeout(1000);
  }
  throw Error('no heartbeat in expected range');
 }
 try {
  await click(p,'接班','#dutyPanel');await title(p,'开始值班');
  await p.getByRole('checkbox',{name:/pump-02/}).uncheck();await item(p,'minutes').fill('1');
  await click(p,'确认接班');await ready();await go('巡视模板');await click(p,'新建模板','#actions');
  await item(p,'name').fill('交接班心跳核验');await item(p,'heartbeat').fill('14');
  for(const c of await p.locator(".patrolPick input").all())if(await c.inputValue()!=="heartbeat")await c.uncheck();
  await click(p,'保存模板');await ready();await go('值班工作台');
  await p.waitForTimeout(68000);
  await click(p,'刷新','#actions');await button(p,'补巡 1 台','#dutyPanel').waitFor({timeout:55000});
  await shot('missed'); console.log("PASS deadline in browser");
  await click(p,'补巡 1 台','#dutyPanel');await title(p,'立即巡视');
  await item(p,'template').selectOption({label:'交接班心跳核验 · v1'});
  await waitAge(17,21);await click(p,'开始巡视');await title(p,'巡视报告');await shot('warn');
  await click(p,'本次关联事项');await title(p,'异常跟踪');await click(p,'接手建单');await item(p,'note').fill("核查上报心跳");
  await click(p,'确认接手建单');await title(p,'巡视工单');await click(p,'复查');await title(p,'复查');
  await waitAge(0,3);await click(p,'确认复查');await title(p,'巡视报告');
  await button(p,'核对并结单').waitFor();await shot('ok');await click(p,'核对并结单');await title(p,'确认恢复');
  await item(p,'note').fill('收到新的心跳，已核验恢复。');await shot('evidence');
  await click(p,'确认恢复并结单');await title(p,'巡视工单');assert.match(await p.locator('#sheetBody').innerText(),/已结单/);await shot('closed');
  console.log('PASS missed reminder, backfill, anomaly, report, claim, fresh recheck and closure');
 }catch(e){await shot('debug');throw e}
};
