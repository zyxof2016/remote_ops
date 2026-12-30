// A handover documents work; only an explicit, scoped transfer changes ticket ownership.
paths.duty=paths.shifts;
Object.assign(messages,{
  already_on_duty:"你已有进行中的值班，请先完成交班。",
  duty_scope_changed:"本班设备状态或权限发生变化，请刷新并核对范围。",
  duty_ineligible:"接班人需对全部所选设备有巡视执行权限。请更换接班人或单独转派工单。",
  patrol_unclaimed:"请先接手建单，再确认恢复。",
  patrol_alert_active:"关联告警仍未恢复，请查看告警时间线。",
  patrol_incident_open:"关联故障工单尚未关闭，请先在原工单核实恢复。",
  patrol_unverified:"复查证据缺失或已超过 90 秒，请再次复查。",
  patrol_no_data:"当前上报数据不完整，请检查连接和采样后重试。",
  patrol_relapse:"当前检查项再次超限，暂不能结单。请核对最新数据，恢复后再试。"
});
const dutyEligible=d=>d?.state==="enabled"&&(can("operator",d)||can("patrol_operator",d));
const onDuty=()=>stage.board.shifts.find(x=>!x.ended);
const incoming=()=>stage.board.shifts.filter(x=>!x.restricted&&x.recipient===me.user_id&&!x.accepted);
const dutyPending=()=>stage.board.active?.devices?.filter(x=>!x.covered)||[];
const dutyExpired=()=>!!stage.board.active?.overdue;
const rateText=(n,t)=>t?n+" / "+t+" · "+Math.round(100*n/t)+"%":"—";
const dutyAction=(shift,key)=>patrolSubmit({action:"duty",shift},key);
function shiftMinutes(){
  const f=field("本班巡视时限（分钟，1 至 1440）","minutes",60,null,"number");
  f.lastChild.min=1;f.lastChild.max=1440;return f;
}
function dutyStart(prior){
  const list=prior?prior.devices.map(device).filter(Boolean):devices.filter(dutyEligible);
  const selected=new Set(list.map(d=>d.device_id)),info=node("strong");
  const count=()=>{info.textContent="本班应巡 "+selected.size+" 台";};
  const pick=patrolPick(list.map(d=>[d.device_id,d.asset_code+" · "+d.name]),selected,count);
  if(prior)for(const x of pick.querySelectorAll("input"))x.disabled=true;
  count();
  sheet(prior?"签收并接班":"开始值班",[
    prior&&pair("交班人 "+prior.owner,prior.note),info,
    !prior&&row(button("全选",()=>toggle(true)),button("清空",()=>toggle(false))),pick,shiftMinutes(),
    node("p","guide","按本班范围核对覆盖率，到时仍未取得有效结果的设备会在工作台提醒。接班不改变排班、审批、权限或工单负责人。")
  ],[["确认接班",async(f,key)=>{
    if(!selected.size||selected.size>1000)throw Error("请选择 1 至 1000 台设备。");
    await dutyAction({...prior?{mode:"accept",id:prior.id,version:prior.version}:{mode:"start",devices:[...selected]},minutes:Number(f.minutes)},key);
    return ()=>{change("desk");show("接班成功。可从本班进度直接开始巡视。");};
  }]],"duty");
  function toggle(b){for(const x of pick.querySelectorAll("input")){x.checked=b;x.onchange();}}
}
async function dutyUsers(dev,incident=false,shift=""){
  const session=csrf;
  const r=await api("/duty-board?device="+encodeURIComponent(dev)+(incident?"&purpose=incident":"")+(shift?"&shift="+encodeURIComponent(shift):""));
  if(!me||session!==csrf)throw Error("登录已切换，请重新选择。");
  return r.users;
}
async function finishDuty(s){
  const candidates=await dutyUsers(s.devices[0],false,s.id);
  const target=field("下一班接收人","recipient","",[["","仅归档，不指定接收人"],...candidates.map(x=>[x,x])]);
  target.lastChild.required=false;
  const data=stage.board.active;
  const outstanding=data.devices.flatMap(d=>d.issues.filter(i=>!i.closed));
  sheet("交班确认",[
    dutyTotals(data),node("p","guide","当前预览，提交时重新核对并保存。未结事项不会自动转派。仅列出能接手本班全部设备的人员。"),
    ...data.devices.filter(x=>!x.covered||x.issues.some(i=>!i.closed)||x.alerts.some(a=>!a.recovered||a.open_ticket)).map(shiftLine),
    target,field("交班说明与后续安排","note"),node("small","","未结巡视事项 "+outstanding.length+" 条，接班人需本人签收。")
  ],[["确认交班",async(f,key)=>{
    await dutyAction({mode:"finish",id:s.id,version:s.version,note:f.note,recipient:f.recipient||null},key);
    return ()=>{change("duty");show(f.recipient?"已交班，等待 "+f.recipient+" 签收。":"交班报告已归档。");};
  }]],"duty");
}
function shiftLine(x){
  const d=device(x.device_id);
  const text=[x.covered?(x.on_time?"按时完成":"逾期补巡")+" · "+time(x.covered):"尚无有效巡视",...x.issues.map(i=>
    patrolChecks[i.kind]+" · "+(i.closed?"已结单":i.verified?"待确认恢复":"未结")+" · "+(i.owner||"待接手")+" · "+(i.last_note||"请核实")),
    ...x.alerts.map(a=>(labels[a.rule]||a.rule)+" · "+(a.recovered?"已恢复":"告警中")+(a.open_ticket?" · 故障工单未结":""))];
  const wrap=node("div","dutyDevice");wrap.append(pair(x.asset+" · "+(d?.name||""),text.join("\n")));
  if(x.run)wrap.append(reportBtn(x.run,"最近报告"));
  for(const i of x.issues)wrap.append(button("工单 "+i.id.slice(0,8),()=>openIssue(i.id)));
  for(const a of x.alerts){const c=stage.cases.find(c=>c.alert_id===a.id);if(c)wrap.append(button("故障工单 "+c.id.slice(0,8),()=>caseDetail(c)));}
  return wrap;
}
function dutyTotals(data){
  const ds=data.devices;
  return facts([["统计时间",time(data.as_of)],["巡视覆盖率",rateText(ds.filter(x=>x.covered).length,ds.length)],
    ["按时巡视",ds.filter(x=>x.on_time).length+" 台"],["待补巡",ds.filter(x=>!x.covered).length+" 台"],
    ["未结巡视事项",ds.reduce((n,x)=>n+x.issues.filter(i=>!i.closed).length,0)+" 条"]]);
}
function exportLog(s){
  const data=s.summary||stage.board.active;
  const rows=[["班次","值班人","开始","巡视截止","交班","接收人","签收","交班说明","设备","有效巡视","按时","最近结果","报告编号","事项","负责人","状态","最近处理","更新","编号"]];
  for(const d of data.devices){
    const head=[s.id,s.owner,s.started,s.due,s.ended,s.recipient,s.accepted,s.note,d.asset,d.covered,d.on_time?"是":"否",patrolNames[d.last]||"未巡",d.run];
    const lines=[...d.issues.map(i=>[patrolChecks[i.kind],i.owner,i.closed?"已结单":i.verified?"待确认恢复":"未结",i.last_note,i.updated,i.id]),
      ...d.alerts.map(a=>[a.rule,"",a.recovered?"恢复":"告警中",a.open_ticket?"故障工单未结":"",a.recovered,a.id])];
    for(const l of lines.length?lines:[["","","","","",""]])rows.push([...head,...l]);
  }
  downloadPatrol("交班-"+s.started.slice(0,10)+"-"+s.id.slice(0,10),rows);
}
function dutyReport(s){
  const a=s.summary||stage.board.active;
  const receive=s.recipient===me.user_id&&!s.accepted;
  sheet(s.ended?"交班报告":"本班进度",[
    pair(s.owner+" · "+time(s.started),s.note||"进行中"),dutyTotals(a),
    node("small","","巡视截止 "+time(s.due)+" · "+(s.recipient?"接收人 "+s.recipient+" · "+(s.accepted?time(s.accepted)+" 签收":"待签收"):"未指定接收人")),
    ...a.devices.map(shiftLine),receive&&onDuty()&&node("p","guide","请先结束当前值班再签收。"),
    sheetActions(button("导出交班 CSV",()=>exportLog(s),""),
      !s.ended&&button("交班",()=>finishDuty(s),"primary"),
      receive&&!onDuty()&&button("签收并接班",()=>dutyStart(s),"primary"),
      s.owner===me.user_id&&s.recipient&&!s.accepted&&withdrawDuty(s))
  ],[],"duty");
}
function withdrawDuty(s){
  return button("撤回交接",()=>sheet("撤回交接",["撤销待签收邀请，保留交班快照和原工单。"],[
    ["确认撤回",(_,key)=>dutyAction({mode:"withdraw",id:s.id,version:s.version},key),"danger"]]));
}
function dutyRows(add,matches){
  for(const s of stage.board.shifts){
    if(!matches(s.id,s.owner,s.recipient,s.note,...(s.summary?.devices||[]).map(x=>x.asset)))continue;
    const locked=s.restricted||(!s.ended&&stage.board.active?.restricted)||s.ended&&!s.summary?.devices;
    add(pair(s.owner,locked?"范围变化":s.devices.length+" 台"),time(s.started),time(s.ended),s.recipient||"—",
      badge(s.accepted?"healthy":s.recipient?"pending":"active",!s.ended?"值班中":s.accepted?"已签收":s.pending||s.recipient?"待签收":"已归档"),
      locked?(s.pending?withdrawDuty(s):"范围已变化"):button(s.ended?"查看交班":"本班进度",()=>dutyReport(s)));
  }
  return ["值班人","接班时间","交班时间","接收人","状态","操作"];
}
function dutyHome(){
  const box=$("dutyPanel");box.replaceChildren();box.hidden=true;
  if(!["desk","duty"].includes(view))return;
  const s=onDuty(),data=stage.board.active,canStart=devices.some(dutyEligible);
  if(!canStart&&!s&&!stage.board.shifts.length&&view!=="desk")return;
  box.hidden=false;
  const roster=stage.shifts.filter(x=>x.user_id===me.user_id&&!x.cancelled_at&&Date.parse(x.starts_at)<=Date.now()&&Date.parse(x.ends_at)>Date.now());
  const header=node("div","shiftTop");
  const title=s?"本班巡视进度":incoming().length?"有交班记录待签收":canStart?"准备接班":"今日巡视";
  header.append(pair(title,s?"接班于 "+time(s.started)+"　巡视截止 "+time(s.due):roster.length?roster.map(x=>groupName(x.group_id)+" · "+tiers[x.tier]+" 至 "+time(x.ends_at)).join("、"):"今日按北京时间统计，日常巡视只读已上报数据。"));
  const actions=row();
  if(view==="desk"&&(canStart||stage.board.shifts.length))actions.append(button("交接记录",()=>change("duty"),""));
  if(s&&data.restricted)actions.append(button("结束失效班次",()=>sheet("范围或权限已变更",["仅释放本人班次，不读取失去权限的设备。"],[["确认结束",(_,k)=>dutyAction({mode:"release",id:s.id,version:s.version},k)]]),""));
  else if(s){
    actions.append(button("本班进度",()=>dutyReport(s),""),button("交班",()=>finishDuty(s),""));
    const todo=dutyPending().map(x=>device(x.device_id)).filter(dutyEligible);
    if(todo.length)actions.append(button(dutyExpired()?"补巡 "+todo.length+" 台":"巡视剩余 "+todo.length+" 台",()=>patrolForm(todo),"primary"));
  }else if(canStart&&!incoming().length)actions.append(button("接班",()=>dutyStart(),"primary"));
  header.append(actions);box.append(header);
  for(const r of incoming())box.append(patrolLine(pair(r.owner+" 交班 · "+r.devices.length+" 台",r.note),button("查看并签收",()=>dutyReport(r),"primary")));
  const all=patrolEligible().length,t=stage.board.totals;
  const metrics=node("div","shiftMetrics");
  if(data?.devices)metrics.append(pair(rateText(data.devices.length-dutyPending().length,data.devices.length),"本班覆盖率"));
  metrics.append(pair(rateText(stage.board.today.length,all),"今日覆盖率"),pair(rateText(t.finished,t.total),"今日任务完成率"),
    pair(String(patrolOpen().length),"未结巡视事项"),pair(String(devices.filter(needsAttention).length),"设备需排查"));
  box.append(metrics);
  if(dutyExpired()&&dutyPending().length)box.append(node("p","gapAlert","漏巡提醒 · "+dutyPending().map(x=>x.asset).slice(0,6).join("、")+" 等 "+dutyPending().length+" 台未取得有效结果，请补巡。"));
  const blocked=patrolData().plans.filter(x=>x.state==="blocked"||x.state==="active"&&Date.parse(x.next_at)+120000<Date.parse(stage.board.now));
  if(blocked.length)box.append(patrolLine(node("strong","gapAlert",blocked.length+" 项计划受阻或已逾期"),button("检查计划",()=>change("plans"))));
  box.append(node("small","muted","覆盖率按有完整检查结论的设备计算。任务完成率按无执行失败的批次计算，仍需核实异常。"));
}

let reportBusy=false,reportEnd=false,reportFailed=false,searchSequence=0,searchTimer=0,searchedRuns=null,lastSearch="";
function resetReports(){
  clearTimeout(searchTimer);searchSequence++;reportBusy=reportEnd=reportFailed=false;
  olderPatrols=[];searchedRuns=null;lastSearch="";
}
function queueReportSearch(){
  const term=query.trim();
  if(lastSearch!==term||reportFailed)resetReports();
  if(!term)return;
  lastSearch=term;reportBusy=true;clearTimeout(searchTimer);
  searchTimer=setTimeout(()=>fetchReports(false),250);
}
async function fetchReports(more){
  const seq=++searchSequence,session=csrf,term=query.trim();
  const args=new URLSearchParams();
  if(term)args.set("search",Object.keys(patrolSources).find(k=>patrolSources[k]===term)||term);
  if(more)args.set("before",(olderPatrols.at(-1)||(term?searchedRuns:patrolData().runs).at(-1)).stamp);
  try{
    const r=await api("/patrols?"+args);
    if(seq!==searchSequence||session!==csrf||view!=="reports"||query.trim()!==term)return;
    if(more)olderPatrols.push(...r.runs);else{searchedRuns=r.runs;olderPatrols=[];}
    reportEnd=r.runs.length<51;reportFailed=false;
  }catch(e){if(seq===searchSequence)reportFailed=true;}
  finally{if(seq===searchSequence&&session===csrf&&view==="reports"){reportBusy=false;draw();}}
}
async function readFinding(id){
  return (await api("/patrols?issue="+encodeURIComponent(id))).issues.find(x=>x.id===id);
}
async function openIssue(id){
  const s=csrf;
  const i=await readFinding(id);
  if(s!==csrf||!me)return;
  if(!i)throw Error("该工单目前不可见。");
  return findingSheet(i);
}
function issueHint(i,d){
  if(!d.deployment_id)return "未找到当前部署。请核对设备是否已完成接入，并联系设备负责人 "+(d.owner_id||"或接入管理员")+"。";
  if(d.link!=="online")return "设备连接异常。请先核对供电、网络和 Agent 服务，等待新心跳。";
  if(i.check.state==="unknown")return "数据不完整，请检查最近上报时间，等待完整采样再复查。";
  return ({heartbeat:"核对心跳时间与正常上报间隔，收到新心跳后复查。",agent:"核对版本和采集状态，必要时联系发布管理员。",services:"核对探针和业务服务，存在关联告警时从原工单处置。",alerts:"查看告警时间线，先完成原工单。",quality:"核对采样缺口和补报队列，等待新的完整窗口。"})[i.kind]||"查看监控趋势，确认是否持续超限。";
}
const canFinish=(i,d)=>dutyEligible(d)&&!!i.verified_run&&(!i.alert_id||i.alert_recovered)&&
  (i.incident?i.incident_state==="closed":!!i.owner&&(i.owner===me.user_id||patrolManager(d)));
function evidenceAge(i){return Math.ceil((Date.parse(i.verified_at)+90000-Date.now())/1000);}
function evidenceClock(i){
  const tag=node("p","guide");
  const tick=()=>{const s=evidenceAge(i);tag.textContent=s>0?"复查证据剩余 "+Math.min(s,90)+" 秒。提交时会再次核对当前值。":"复查证据已过期，请重新复查。";};
  tick();
  const timer=setInterval(()=>{if(tag.isConnected&&$("sheet").open)tick();else clearInterval(timer);},1000);
  return tag;
}
function issueLink(i){
  return button("复制工单链接",async()=>{
    const url=new URL(location.href);url.search="";url.hash="findings/"+i.id;
    await navigator.clipboard.writeText(url.href);
    $("sheetError").textContent="已复制。仅有设备查看权限的人员可打开。";
  });
}
async function editFinding(i,mode){
  const d=device(i.device_id),session=csrf,extra=[],k=findingActions[mode];
  if(mode==="transfer"){
    const users=(await dutyUsers(i.device_id)).filter(x=>x!==i.owner);
    if(!users.length)throw Error("该设备暂无其他有巡视执行权限的接手人。请联系权限管理员。");
    extra.push(field("接手人","recipient","",[["","选择有权限的接手人"],...users.map(x=>[x,x])]));
  }
  if(mode==="close"){
    const {current}=await api("/duty-board?issue="+i.id);
    extra.push(facts([["异常时",i.check.detail],["复查通过",i.evidence?.detail+" · "+time(i.verified_at)],
      ["当前核验",patrolNames[current.state]+" · "+current.detail]]),evidenceClock(i));
  }
  if(session!==csrf||!me)return;
  sheet(k,[
    pair(d.asset_code,patrolChecks[i.kind]+(mode==="close"?"":" · 最近异常 "+i.check.detail)),...extra,
    field(mode==="close"?"恢复依据和结论":"处理说明","note",mode==="recheck"?"核对最新数据":"")
  ],[[({close:"确认恢复并结单",note:"保存进展",transfer:"确认转派"})[mode]||"确认"+k,async({note,recipient},key)=>{
    const r=await patrolSubmit({action:"finding",id:i.id,version:i.version,mode,note,recipient},key);
    return ()=>mode==="recheck"?patrolReport(r.id,i.id):openIssue(i.id);
  }]]);
}
async function followReport(id,issue){
  const s=csrf;
  const links=issue?[issue]:(await api("/duty-board?run="+id)).links;
  if(s!==csrf||!me)return;
  if(!links.length){$("sheetError").textContent="本次报告没有关联异常。";return;}
  if(links.length===1)return openIssue(links[0]);
  $("sheet").close();
  await refresh();
  if(me&&s===csrf&&!unavailable)change("findings","linked:"+links.join(","));
}
