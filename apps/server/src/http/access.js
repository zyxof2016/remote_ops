// Inspection eligibility, authenticator replacement and enrollment guidance.
Object.assign(labels,{inspect_grant:"巡检资格",mfa_recovery:"更换验证器"});
Object.assign(messages,{
  inspection_pending_grant:"该账号和设备已有待审批的资格申请，请刷新后查看原单。",
  access_changed:"账号权限、部署或有效期已变化，请刷新后重新核对。",
  recovery_invalid:"无法核实恢复申请。请检查组织、用户名、密码与绑定状态，或重新开始。",
  recovery_pending:"已有更换申请待复核，请联系审批人核对。有效期为一小时。",
});
const inspectOnly=d=>(!!nomination(d)||historyAllowed(d))&&!can("operator",d)&&!can("monitoring_admin",d);
const historyAllowed=d=>!!d && remoteSessions(d).some(a=>a.applicant===me.user_id && a.parameters.inspection_level);
function inspectionHint(d) {
  if(!nomination(d))return "仅可查看历史记录。申请新巡检请联系安全管理员核对当前部署的资格。";
  if(d.state!=="enabled")return "请先在设备台账核对启用状态。";
  if(d.link!=="online" || d.freshness!=="fresh" || d.degraded)return guidance(d);
  if(!personalFactor.enabled)return "请先绑定本人动态码，再提交只读巡检申请。";
  return "只读巡检资格至 "+time(nomination(d).valid_until)+"。每次巡检需单独审批，进入时验证本人动态码。";
}
const backupNames={database:"数据库备份",sealed:"加密备份",drill:"恢复演练"};
function showBackup(items){
  const parts=[node("p","guide","数据库与加密备份超过 36 小时、恢复演练超过 30 天会提示异常。仅统计已通过校验的记录。")];
  for(const b of items){
    parts.push(pair(backupNames[b.kind]+" · "+({missing:"尚未验证",stale:"请复查时间",ok:"正常"})[b.status],
      b.completed_at ? "上次通过 "+time(b.completed_at) : "没有成功回执"));
  }
  parts.push(node("p","muted","待备份保管方提供独立公钥后，由部署人员分别加密并交付数据库与动态码密钥。生成加密文件不代表已异地保管。"));
  sheet("备份与恢复",parts,[],"users");
}
async function accessDesk(){
  const token=csrf;
  const records=await api("/inspection-access");
  if(!me||csrf!==token)return;
  accessData=records;
  const parts=[node("p","guide","资格只允许申请巡检。审批通过后仍需本人绑定动态码，按次申请会话。撤销将立即结束这个部署上的受控巡检。")];
  const pending=(await all("/approvals")).filter(a=>a.action==="inspect_grant" && a.state==="pending");
  if(!me||csrf!==token)return;
  for(const a of pending)parts.push(row(pair(a.parameters.user_id+" · "+(device(a.targets[0].device_id)?.asset_code||"未知设备"),a.ticket+" · 待审批"),button("查看申请",()=>review(a))));
  for(const x of accessData.items){
    const d=device(x.device_id);
    if(!d)continue;
    parts.push(pair(x.user_id+" · "+d.asset_code,(x.current?(x.eligible?"有效":"已失效"):"历史部署")+" · "+(x.bound?"已绑定动态码":"未绑定动态码")+" · 至 "+time(x.valid_until)),
      row(x.current && button("续期",()=>grantInspection(x)),button("撤销资格",()=>removeInspection(x,d),"danger")));
  }
  if(!pending.length&&!accessData.items.length)parts.push(node("p","muted","目前没有巡检资格。请选择已有查看权的账号和设备。"));
  parts.push(sheetActions(button("申请资格",()=>grantInspection(),"primary"),button("备份与恢复",()=>showBackup(accessData.backups))));
  sheet("巡检资格管理",parts,[],"bindings");
}
function grantInspection(prior, focus){
  const people=stage.accounts.items.filter(x=>x.active && x.activated && (!prior||x.user_id===prior.user_id));
  const targets=devices.filter(d=>d.state==="enabled" && d.deployment_id && (!prior||d.device_id===prior.device_id));
  if(!people.length||!targets.length)return sheet("暂不可申请",[node("p","guide","需要已激活账号和已启用且完成部署的设备。")]);
  const no=ticket();no.lastChild.value="SCOPE-"+crypto.randomUUID().slice(0,8);
  const end=dateInput("资格截止时间（最多 8 天）","until",focus ? 120 : 1440);
  if (focus) no.lastChild.readOnly = true;
  if(prior && !focus)end.lastChild.value=new Date(Math.min(Date.parse(prior.valid_until)+86400000,workTime()+7*86400000)-new Date().getTimezoneOffset()*60000).toISOString().slice(0,16);
  sheet(prior?"续期巡检资格":"申请巡检资格",[
    node("p","guide","申请人与受益人都不能自批。审批后只授予当前部署的巡检申请资格，不增加运维角色。"),
    focus ? facts([["账号",me.user_id],["设备",focus.asset_code+" · "+focus.name],["部署",focus.deployment_id]]) :
    field("账号","user_id",prior?.user_id||"",[...(!prior?[["","请选择已有设备查看权的账号"]]:[]),...people.map(p=>[p.user_id,p.user_id+" · "+(p.display_name||p.user_id)])]),
    !focus && field("目标设备","device_id",prior?.device_id||"",[...(!prior?[["","选择一台设备"]]:[]),...targets.map(d=>[d.device_id,d.asset_code+" · "+d.name])]),
    prior&&pair("原截止时间",time(prior.valid_until)),end,no,reason()
  ],[["提交资格申请",async(f,key)=>{
    if (focus) {
      f.user_id = me.user_id;
      f.device_id = focus.device_id;
      const latest = device(f.device_id);
      if (!latest || latest.deployment_id !== focus.deployment_id || latest.version !== focus.version) throw Error(messages.access_changed);
    }
    const d=device(f.device_id),until=Date.parse(f.until),now=workTime();
    if(!d||!Number.isFinite(until)||until<now+1800000||until>now+8*86400000||(prior&&until<=Date.parse(prior.valid_until)))throw Error("请设置至少 30 分钟、最多 8 天的期限。续期须晚于原截止时间。");
    return trackedRequest(await api("/approvals",{action:"inspect_grant",parameters:{user_id:f.user_id},
      ticket:f.ticket,reason:f.reason,targets:[{device_id:d.device_id,device_version:d.version,deployment_id:d.deployment_id}],
      redeem_by:iso(Math.min(until,now+4*3600000)),authorized_until:iso(until)},{key}));
  }]],"bindings");
}
function removeInspection(x,d,session){
  sheet("撤销巡检资格",[facts([["账号",x.user_id],["设备",d.asset_code],["部署",x.deployment_id],["资格至",time(x.valid_until)]]),
    node("p","guide","同时撤销相关待审续期和活动巡检。历史记录保留，其他权限不变。"),reason()],
    [["确认撤销",async(f,key)=>{
      const {user_id,device_id,deployment_id,valid_until}=x;
      await api("/inspection-access",{user_id,device_id,deployment_id,valid_until,reason:f.reason},{key});
      if (session) {
        session.joined = false;
        return () => stationSync(session);
      }
      return accessDesk;
    },"danger"]],"bindings");
}
let accessData=null;
function accessButtons(actions){
  if(!accessData||!["users","bindings","remote","desk"].includes(view))return;
  if(view!=="desk")actions.append(button(view==="remote"?"管理巡检资格":"巡检资格",accessDesk));
  const count=accessData.backups.filter(b=>b.status!=="ok").length;
  actions.append(button(count?"备份待核验 · "+count:"备份正常",()=>showBackup(accessData.backups),count?"danger":""));
}
if($("recoverFactor"))$("recoverFactor").onclick=()=>{
  const form=$("login").elements;
  const selected=signInProof?.organizations.find(o=>o.org_id===$("loginOrg").value);
  const org_id=selected?.home_org||$("loginOrg").value,user_id=form.user_id.value.trim();
  if(!org_id||!user_id)return;
  form.password.value="";form.code.value="";
  sheet("验证器丢失",[
    node("p","guide","只适用于已绑定动态码的个人账号。先验证密码，登记并验证新设备，再由两名审批人分别通过已知渠道核实本人及申请编号。复核通过前原绑定保持有效。"),
    facts([["组织",org_id],["用户名",user_id]]),
    field("当前密码","password","",null,"password")
  ],[["登记新验证器",async f=>{
    const proof=crypto.randomUUID().replaceAll("-","")+crypto.randomUUID().replaceAll("-","");

    const submit=$("edit").onsubmit;
    const draft=await api("/auth/recovery",{org_id,user_id,...f,proof});
    if(!me && $("sheet").open && submit===$("edit").onsubmit)bindFactor(draft,{org_id,user_id,proof});
  }]],"users");
};
function enrollmentSteps(d,setup,certificate=false){
  const win=d.target==="windows_x86_64",box=node("div","setupSteps");
  const registered=d.state==="enabled",online=registered&&d.link==="online";
  const steps=[
    ["登记设备",true],[registered?"已启用":"兑换激活码",registered],["有效证书",certificate],
    ["收到心跳",!!d.heartbeat_at],["监控验收",certificate&&!!d.heartbeat_at&&online&&d.freshness==="fresh"&&!d.degraded]
  ];
  const next=steps.findIndex(x=>!x[1]);
  for(const [i,[name,ok]] of steps.entries()){
    const el=node("span",ok?"complete":i===next?"current":"",(ok?"✓ ":String(i+1)+" · ")+name);
    box.append(el);
  }
  const help=node("details","setupHelp");
  help.append(node("summary","","安装前检查与故障定位"),node("p","muted",win?"使用 x64 Windows、管理员权限及允许执行受信脚本的 PowerShell 5.1 或以上版本。":"核对系统架构、systemd 和安装权限。"));
  const port=setup?.mqtt_port;
  if(port){
    const host=location.hostname;
    help.append(pair("仅需出站连接",host+" · HTTPS "+(location.port||443)+" · MQTT TLS "+port));
    if(win)help.append(node("pre","remoteConsole","Test-NetConnection "+host+" -Port "+(location.port||443)+"\nTest-NetConnection "+host+" -Port "+port));
  }
  help.append(pair("激活失败","核对设备平台、系统时间和下载版本。已兑换后网络中断请保留身份目录，使用同一安装包重试。"),
    pair("已激活但无心跳","检查 Agent 服务运行状态、证书和 MQTT 出站连接。"),
    pair("在线但缺少指标","等待一个完整的 30 秒采样窗口，检查时钟和补报队列。"),
    node("pre","remoteConsole",win?"Get-Service RemoteOpsAgent":"systemctl status remote-ops-agent.service"));
  const panel=node("div","setupProgress");
  panel.append(box,help);
  if(registered && next>=0){
    panel.append(row(button("重新检查接入",async()=>{
      const who=csrf,latest=await api(devPath(d));
      if(who===csrf && panel.isConnected && $("sheet").open)await detail(latest);
    }),node("small","muted",certificate?"首个完整窗口约需 30 秒。":"请检查证书是否已启用或过期。")));
  }
  return panel;
}
