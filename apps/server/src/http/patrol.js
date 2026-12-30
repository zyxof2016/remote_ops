// Patrols read monitoring data. The existing inspection and remediation gates are separate.
const patrolViews=["patrol","plans","templates","reports","findings"];
Object.assign(paths,{patrol:"M4 4h16v17H4z M8 2v4h8V2 M8 13l3 3 5-6",plans:paths.shifts,templates:paths.rules,reports:paths.audit,findings:paths.alerts});
Object.assign(messages,{
  invalid_patrol:"请检查巡视范围、模板和执行时间，单批最多 1000 台。",
  patrol_changed:"计划、模板或设备部署已变化，请刷新核对。",
  patrol_unverified:"需要 90 秒内的新复查证据，关联告警须恢复且故障工单须结单。"
});
Object.assign(labels,{patrol_change:"巡视操作",patrol_schedule:"定时巡视",patrol_export:"巡视报告导出",patrol_complete:"巡视完成"});
const patrolChecks={heartbeat:"心跳",cpu:"CPU",memory:"内存",services:"服务探针",agent:"Agent",quality:"数据质量",alerts:"活动告警"};
const patrolNames={normal:"正常",warning:"警告",abnormal:"异常",unknown:"待核实",failed:"失败",queued:"排队中",none:"未巡视"};
const patrolSources={manual:"立即巡视",scheduled:"定时巡视",manual_plan:"计划手动执行",repeat:"再次巡视",recheck:"异常复查"};
const findingActions={retire:"归档原部署",claim:"接手建单",recheck:"复查",close:"确认恢复"};
const patrolFilters=[["normal","正常"],["problem","警告或异常"],["waiting","待核实或未完成"]];
const patrolChosen=new Set();
let olderPatrols=[],reportPoll=0;
function clearPatrol(){patrolChosen.clear();olderPatrols=[];clearTimeout(reportPoll);}
const patrolData=()=>stage.patrol;
const patrolManager=d=>can("monitoring_admin",d)||can("patrol_manager",d);
const patrolAdmin=()=>orgRole("monitoring_admin")||orgRole("patrol_manager");
const canTemplate=()=>patrolAdmin()||me.roles.includes("patrol_manager");
const runnable=d=>d?.state==="enabled"&&(can("operator",d)||can("patrol_operator",d)||patrolManager(d));
const planDevice=d=>d?.state==="enabled"&&patrolManager(d);
const patrolState=s=>badge(({normal:"healthy",abnormal:"firing",warning:"pending",unknown:"pending",failed:"failed"})[s]||"",patrolNames[s||"none"]);
const patrolClass=s=>s==="normal"?"normal":["abnormal","warning"].includes(s)?"problem":"waiting";
const findingState=i=>i.events.at(-1)?.mode==="retire"?"原部署已归档":i.closed?"已结单":i.verified_run?"待确认恢复":i.incident?"关联故障工单":i.owner?"处理中":"待跟踪";
const patrolOpen=()=>patrolData().issues.filter(i=>!i.closed);
const patrolTicketsList=()=>patrolData().issues.filter(i=>i.owner&&!i.incident);
const patrolTicketSummary=()=>patrolTicketsList().map(i=>({owner:i.owner,state:i.closed?"closed":i.verified_run?"verifying":"assigned"}));
const patrolLatest=()=>new Map(patrolData().latest.map(i=>[i.device_id,i]));
const patrolEligible=()=>devices.filter(d=>d.state==="enabled");
const templateText=t=>t.name+" · v"+t.version;
const patrolSubmit=(data,key)=>api("/patrols",data,{key});
const reportBtn=(id,label="查看报告")=>button(label,()=>patrolReport(id));
function patrolTiles(){
  const latest=patrolLatest(),all=patrolEligible(),count=s=>all.filter(d=>patrolClass(latest.get(d.device_id)?.status)===s).length;
  return [["在管设备",all.length,"启用的设备","devices","","patrol",""],
    ["正常",count("normal"),"最近一次结果","patrol","green","patrol","normal"],
    ["警告与异常",count("problem"),"按设备去重","alerts","amber","patrol","problem"],
    ["待核实或未完成",count("waiting"),"含未巡视和失败","reports","","patrol","waiting"]];
}
function patrolScope(){
  const latest=patrolLatest();
  return devices.filter(d=>d.state==="enabled"&&(!group||d.group_id===group)&&
    (view==="devices"?fits(d):!status||patrolClass(latest.get(d.device_id)?.status)===status)&&
    [d.name,d.device_id,d.asset_code,d.site,...(d.tags||[]),d.owner_id,labels[d.target],d.agent_version,groupName(d.group_id)]
      .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
}
function patrolButtons(bar){
  const p=patrolData(),guide=$("journey"),canRun=devices.some(runnable),canPlan=devices.some(planDevice);
  if(view!=="reports")olderPatrols=[];
  const allowed=new Set(devices.filter(runnable).map(d=>d.device_id));
  for(const k of patrolChosen)if(!allowed.has(k))patrolChosen.delete(k);
  if(view==="desk")bar.append(button("巡视待办 · "+patrolOpen().length,()=>change("findings","open"),"","patrol"));
  if(view==="devices"&&canRun)bar.append(button("批量巡视",()=>patrolForm(patrolScope().filter(runnable)),"","patrol"));
  if(view==="patrol"){
    if(canPlan)bar.append(button("新建计划",()=>patrolForm(patrolScope().filter(planDevice),true),""));
    if(canRun)bar.append(button("立即巡视",()=>patrolForm(patrolChosen.size?[...patrolChosen].map(device):patrolScope().filter(runnable)),"primary","patrol"));
    const active=p.runs.find(r=>!r.finished),last=p.runs[0];
    guide.append(pair(active?"执行中 · "+active.done+" / "+active.total:last?"最近执行 · "+templateText(last.template):"还没有巡视记录",
      active?time(active.created):last?time(last.created)+" · "+last.done+" 台已完成":"可按分组或筛选结果一次巡视多台设备"),
      active?reportBtn(active.id,"查看进度"):button("巡视记录",()=>change("reports")),
      button("待跟踪 "+patrolOpen().length,()=>change("findings","open")));
  }
  if(view==="plans"&&canPlan)bar.append(button("新建计划",()=>patrolForm(devices.filter(planDevice),true),"primary","plus"));
  if(view==="templates"&&canTemplate())bar.append(button("新建模板",()=>patrolTemplate(),"primary","plus"));
  if(view==="reports"){
    if(canRun)bar.append(button("立即巡视",()=>patrolForm(devices.filter(runnable)),"primary","patrol"));
    const tail=olderPatrols.at(-1)||p.runs.at(-1);
    if(tail&&p.runs.length===51)bar.append(button("更早记录",async()=>{
      const session=csrf,more=await api("/patrols?before="+tail.stamp);
      if(session!==csrf||view!=="reports")return;
      olderPatrols.push(...more.runs);draw();
      if(!more.runs.length)show("已经是最早记录。");
    },""));
  }
  if(view==="findings"){
    guide.append(pair("未结事项 "+patrolOpen().length,"同一部署、模板版本和检查项重复出现时合并。结单前须复查。"),
      button("只看未结",()=>{status="open";page=0;render();}),button("全部记录",()=>{status="";page=0;render();}));
  }
}
function patrolChoices(tools){
  if(view==="findings"&&status)tools.append(badge("active",status==="open"?"仅未结":"仅本次巡视"));
  if(view!=="patrol"||!devices.some(runnable))return;
  const count=node("span","muted");
  count.id="patrolCount";
  tools.append(button("选中筛选结果",()=>{for(const d of patrolScope().filter(runnable))patrolChosen.add(d.device_id);draw();}),
    button("清空选择",()=>{patrolChosen.clear();draw();}),count);
}
function selectionCount(){if($("patrolCount"))$("patrolCount").textContent="已选 "+patrolChosen.size+" 台";}
function patrolRows(add,matches){
  const p=patrolData();
  if(view==="patrol"){
    const latest=patrolLatest();
    selectionCount();
    for(const d of patrolScope()){
      const item=latest.get(d.device_id),check=node("input"),cell=node("label","patrolCheck");
      check.type="checkbox";check.disabled=!runnable(d);check.checked=patrolChosen.has(d.device_id);
      check.onchange=()=>{if(check.checked)patrolChosen.add(d.device_id);else patrolChosen.delete(d.device_id);selectionCount();};
      cell.append(check,pair(d.name,d.asset_code));
      add(cell,groupName(d.group_id),badge(d.link),patrolState(item?.status),
        pair(item?.template||"—",item&&time(item.checked)),row(runnable(d)&&button("巡视",()=>patrolForm([d])),item&&reportBtn(item.run_id),button("详情",()=>detail(d))));
    }
    return ["设备 / 资产编号","分组","当前连接","最近巡视","模板 / 检查时间","操作"];
  }
  if(view==="templates"){
    for(const t of p.templates){
      const r=t.rules,edit=patrolAdmin()?!t.personal_owner:t.builtin?canTemplate():canTemplate()&&t.personal_owner===me.user_id;
      if(!matches(t.name,t.id,r.service,...r.checks.map(k=>patrolChecks[k])))continue;
      add(pair(t.name,"v"+t.version),t.builtin?"内置":t.personal_owner?"个人":"自定义",r.checks.map(k=>patrolChecks[k]).join("、"),
        patrolState(r.severity),row(button("详情",()=>sheet("模板详情",[patrolTemplateInfo(t)])),devices.some(runnable)&&button("使用",()=>patrolForm(devices.filter(runnable),false,t)),
        edit&&button(t.builtin?"复制":"编辑",()=>patrolTemplate(t)),edit&&!t.builtin&&button("归档",()=>sheet("归档模板",[pair(t.name,"已创建的计划继续使用原版本，停止定时执行请到巡视计划暂停。")],
          [["确认归档",(_,key)=>patrolSubmit({action:"archive",id:t.id,version:t.version},key),"danger"]]))));
    }
    return ["模板 / 版本","来源","检查项","阈值等级","操作"];
  }
  if(view==="plans"){
    for(const x of p.plans){
      if(!matches(x.id,x.name,x.owner,x.template.name))continue;
      const allowed=x.owner===me.user_id||patrolAdmin(),enabled=x.state==="active";
      const ready=allowed&&x.devices.every(k=>planDevice(device(k)));
      add(pair(x.name,x.owner+" · "+x.devices.length+" 台"),templateText(x.template),
        x.schedule.startsWith("every:")?"每 "+x.schedule.slice(6)+" 分钟":"每日 "+x.schedule,
        pair(time(x.next_at),x.state==="blocked"?"请检查创建者权限或设备状态":""),
        badge(enabled?"active":x.state==="blocked"?"failed":"",""+({active:"运行中",paused:"已暂停",blocked:"已阻止"})[x.state]),
        row(button("详情",()=>patrolPlanInfo(x)),ready&&button("立即执行",()=>scheduleAction(x,"run")),
        allowed&&button(enabled?"暂停":"恢复",()=>scheduleAction(x,enabled?"pause":"resume"))));
    }
    return ["名称 / 创建人","模板","频率","下次执行","状态","操作"];
  }
  if(view==="reports"){
    const shown=new Set();
    for(const r of [...p.runs,...olderPatrols]){
      if(shown.has(r.id)||!matches(r.id,r.plan_id,r.template.name,r.owner,patrolSources[r.source]))continue;
      shown.add(r.id);
      const progress=node("progress","patrolMeter");progress.max=r.total;progress.value=r.done;
      const n=pair(r.done+" / "+r.total,"");n.append(progress);
      add(pair(r.template.name,r.id.slice(0,10)+" · "+patrolSources[r.source]),pair(time(r.created),r.owner),n,
        r.normal+" 正常 · "+(r.done-r.normal)+" 需关注",badge(!r.finished?"pending":r.errors?"failed":"active",!r.finished?"执行中":r.errors?"部分失败":"已完成"),
        row(reportBtn(r.id,r.finished?"查看报告":"查看进度"),r.finished&&button("导出 CSV",()=>patrolCsv(r.id))));
    }
    return ["巡视任务 / 来源","开始时间 / 发起人","进度","结果","状态","操作"];
  }
  for(const i of p.issues){
    const d=device(i.device_id);
    if((status==="open"&&i.closed)||(status.startsWith("run:")&&i.last_run!==status.slice(4))||!matches(i.id,i.name,d?.name,d?.asset_code,i.kind,patrolChecks[i.kind],i.owner,i.incident,i.alert_id))continue;
    add(pair(d?.name||i.device_id,d?.asset_code),pair(patrolChecks[i.kind],i.check.detail),pair(i.name,"v"+i.revision),
        pair(time(i.updated),i.owner||"未接手"),badge(i.closed?"active":"pending",findingState(i)),
        row(button(i.closed?"详情":"跟踪",()=>findingSheet(i)),reportBtn(i.last_run,"原始报告")));
  }
  return ["设备","异常项 / 证据","模板","更新时间 / 负责人","状态","操作"];
}
function patrolTickets(add,matches){
  for(const i of patrolTicketsList()){
    const d=device(i.device_id);
    if(!fits({owner:i.owner,state:i.closed?"closed":i.verified_run?"verifying":"assigned"})||!matches(i.id,i.owner,d?.name,d?.asset_code,i.name,patrolChecks[i.kind]))continue;
    add(pair("巡视 · "+patrolChecks[i.kind],d?.name),pair(i.id.slice(0,10),i.owner),badge(i.closed?"active":"pending",findingState(i)),
      badge(i.verified_run?"recovered":"pending",i.verified_run?"复查正常":"待复查"),time(i.updated),button("巡视工单",()=>findingSheet(i)));
  }
}

function patrolInput(title,name,value){
  const group=field(title,name,value);group.lastChild.required=false;return group;
}
function patrolGroup(...nodes){
  const grid=node("div","patrolGrid");grid.append(...nodes.filter(Boolean));return grid;
}
function patrolPick(choices,selected,update){
  const box=node("div","patrolPick");
  for(const [value,text] of choices){
    const input=node("input"),label=node("label","",text);
    input.type="checkbox";input.value=value;input.checked=selected.has(value);
    input.onchange=()=>{if(input.checked)selected.add(value);else selected.delete(value);update?.();};
    label.prepend(input);box.append(label);
  }
  return box;
}
function patrolTemplateInfo(t){
  const r=t.rules;
  return facts([["模板",templateText(t)],["检查项",r.checks.map(k=>patrolChecks[k]).join("、")],
    ["心跳时限",r.heartbeat+" 秒"],["资源阈值","CPU "+r.cpu+"% · 内存 "+r.memory+"% · 连续 "+r.windows+" 个窗口"],
    ["探针",r.service||"全部已配置探针"],["Agent 版本",r.version||"仅检查采集状态"],["阈值等级",patrolNames[r.severity]]]);
}
function patrolTemplate(t){
  const r=(t||patrolData().templates.find(x=>x.id==="daily")).rules,update=t&&!t.builtin;
  const checks=new Set(r.checks);
  const number=(title,key,max)=>{
    const f=field(title,key,r[key],null,"number");f.lastChild.min="1";f.lastChild.max=max;return f;
  };
  sheet(update?"编辑巡视模板":"新建巡视模板",[
    !patrolAdmin()&&node("small","guide","当前授权只能保存个人模板，执行时仍受设备权限限制。"),
    field("模板名称","name",update?t.name:""),node("strong","","选择检查项"),
    patrolPick(Object.entries(patrolChecks),checks),
    patrolGroup(number("心跳时限（秒）","heartbeat",90),number("连续资源窗口","windows",5),
      number("CPU 阈值（%）","cpu",100),number("内存阈值（%）","memory",100),
      patrolInput("指定探针，留空检查全部","service",r.service),patrolInput("指定 Agent 版本，可选","version",r.version)),
    field("达到阈值时","severity",r.severity,[["warning","警告"],["abnormal","异常"]]),
    node("p","guide","只计算所选检查项。达到或超过阈值会生成跟踪记录，数据不足时标记待核实。")
  ],[["保存模板",async (f,key)=>{
    if(!checks.size)throw Error("请至少选择一个检查项。");
    const {name,...rules}=f;
    for(const k of ["heartbeat","windows","cpu","memory"])rules[k]=Number(rules[k]);
    await patrolSubmit({action:"template",name,rules:{...rules,checks:[...checks]},...(update?{id:t.id,version:t.version}:{})},key);
    return "巡视模板已保存。";
  }]]);
}
function patrolForm(list,plan=false,t=null){
  if(!list.length)throw Error("当前范围没有可巡视设备，请调整筛选条件或核对权限。");
  const selected=new Set(list.map(d=>d.device_id));
  const info=node("strong"),choices=patrolData().templates;
  const choice=field("巡视模板","template",t?.id||"daily",choices.map(x=>[x.id,templateText(x)]));
  const summary=node("small");
  const pick=()=>choices.find(x=>x.id===choice.lastChild.value);
  choice.lastChild.onchange=()=>{summary.textContent=pick().rules.checks.map(k=>patrolChecks[k]).join(" · ");};choice.lastChild.onchange();
  const update=()=>{info.textContent="已选 "+selected.size+" / "+list.length+" 台";};
  const box=patrolPick(list.map(d=>[d.device_id,d.asset_code+" · "+d.name]),selected,update);
  const toggle=state=>{for(const el of box.querySelectorAll("input")){el.checked=state;el.onchange();}};
  update();
  const mode=field("执行频率","mode","daily",[["daily","按北京时间每天执行"],["every","按固定间隔"]]);
  const times=field("每日时间（英文逗号分隔）","times","08:30,17:30");
  const minutes=field("间隔分钟（1–1440）","minutes",60,null,"number");
  mode.lastChild.onchange=()=>{
    const daily=mode.lastChild.value==="daily";
    minutes.hidden=minutes.lastChild.disabled=daily;times.hidden=times.lastChild.disabled=!daily;
    minutes.style.display=daily?"none":"";times.style.display=daily?"":"none";
  };
  mode.lastChild.onchange();
  sheet(plan?"新建巡视计划":"立即巡视",[
    plan&&field("计划名称","name"),choice,summary,
    plan&&mode,plan&&times,plan&&minutes,
    row(info,button("全选",()=>toggle(true)),button("清空",()=>toggle(false))),box,
    node("p","guide",plan?"按当前清单和模板版本执行。创建人为负责人，异常进入工作台。":"范围已固定，只读取已上报数据。完成后可导出报告或跟踪异常。")
  ],[[plan?"保存计划":"开始巡视",async(f,key)=>{
    if(!selected.size||selected.size>1000)throw Error("请选择 1 至 1000 台设备。");
    const t=pick(),payload={devices:[...selected],template:t.id,version:t.version};
    if(plan){
      const schedule=f.mode==="daily"?f.times.replaceAll("，",",").replaceAll(" ",""):"every:"+f.minutes;
      await patrolSubmit({action:"plan",name:f.name,schedule,...payload},key);
      return ()=>{change("plans");show("计划已启用，下一次执行时间见列表。");};
    }
    const r=await patrolSubmit({action:"start",...payload},key);
    return ()=>{patrolChosen.clear();change("reports");return patrolReport(r.id);};
  }]]);
}
function patrolPlanInfo(x){
  sheet("计划详情",[pair(x.name,"创建人 "+x.owner+" · "+x.devices.length+" 台"),patrolTemplateInfo(x.template),
    pair("设备清单",x.devices.map(k=>device(k)?.asset_code||k).join("、")),
    sheetActions(button("执行记录",()=>change("reports","",x.id),"primary"))]);
}
function scheduleAction(x,mode){
  const name={run:"立即执行",pause:"暂停计划",resume:"恢复计划"}[mode];
  sheet(name,[pair(x.name,templateText(x.template)+" · "+x.devices.length+" 台"),
    node("p","guide",mode==="pause"?"暂停后不再产生新任务，已排队的批次会继续。":"按计划原设备清单和模板版本执行。")],
    [["确认"+name,async(_,key)=>{
      const r=await patrolSubmit({action:"schedule",id:x.id,version:x.version,mode},key);
      return mode==="run"?()=>patrolReport(r.id):"计划状态已更新。";
    }]]);
}
function patrolLine(...parts){
  const n=node("div","patrolLine");n.append(...parts.filter(Boolean));return n;
}
function findingSheet(i){
  if(!i)return show("记录已更新，请刷新核对。");
  const d=device(i.device_id),c=stage.cases.find(c=>c.id===i.incident),a=alerts.find(a=>a.alert_id===i.alert_id);
  const old=d.state==="retired"||(d.deployment_id||"")!==i.deployment;
  const operator=can("operator",d)||can("patrol_operator",d),active=!i.closed&&!old;
  const act=mode=>button(findingActions[mode],()=>sheet(findingActions[mode],[
    pair(d.asset_code,patrolChecks[i.kind]+" · "+i.check.detail),
    field("处理说明","note",mode==="recheck"?"核对最新数据":"")
  ],[["确认"+findingActions[mode],async({note},key)=>{
    const r=await patrolSubmit({action:"finding",id:i.id,version:i.version,mode,note},key);
    return ()=>mode==="recheck"?patrolReport(r.id,i.id):findingSheet(patrolData().issues.find(x=>x.id===i.id));
  }]]),"primary");
  sheet(i.owner?"巡视工单":"异常跟踪",[
    facts([["设备",d.asset_code],["检查项",i.name+" · "+patrolChecks[i.kind]],["最近异常",i.check.detail],["状态",findingState(i)],
     ["首次发现",time(i.opened)],["跟踪编号",i.id],["负责人",i.owner||c?.owner||"未接手"]]),
    row(reportBtn(i.first_run,"首次报告"),reportBtn(i.last_run,"最近异常报告"),i.verified_run&&reportBtn(i.verified_run,"恢复证据"),
      a&&button("查看告警",()=>timeline(a)),c&&button("故障工单",()=>caseDetail(c))),
    ...i.events.map(e=>patrolLine(pair(findingActions[e.mode]+" · "+e.actor,e.note),node("small","",time(e.at)))),
    active&&node("p","guide",i.incident&&i.incident_state!=="closed"?"先完成关联故障工单，再复查。":"复查使用原模板和部署，需有新的正常数据。请在复查后 90 秒内确认恢复。"),
    old&&!i.closed&&node("p","guide","原部署已结束，不能用新部署证明原异常已恢复。监控管理员可说明原因并归档，关联工单须先结单。"),
    sheetActions(old&&!i.closed&&patrolManager(d)&&act("retire"),active&&can("operator",d)&&a&&!i.alert_recovered&&!i.incident&&button("接手告警建单",()=>ack(a),"primary"),
      active&&operator&&!i.owner&&!i.incident&&(!i.alert_id||i.alert_recovered)&&act("claim"),
      active&&runnable(d)&&act("recheck"),
      active&&operator&&i.verified_run&&(!i.incident||i.incident_state==="closed")&&(!i.owner||i.owner===me.user_id||patrolManager(d))&&act("close"))
  ],[],"findings");
}

function reportChecks(x){
  if(x.status==="failed")return messages[x.result.error]||"执行失败，请检查部署和权限";
  return Object.entries(x.result?.checks||{}).map(([k,c])=>patrolChecks[k]+" · "+patrolNames[c.state]+"　"+c.detail).join("\n");
}
async function patrolReport(id,issue=null,previous=null){
  clearTimeout(reportPoll);
  const session=csrf,token=++patrolSequence;
  const r=await api("/patrols/"+id);
  if(!me||session!==csrf||token!==patrolSequence||(previous&&(! $("sheet").open||previous!==$("sheetBody"))))return;
  const done=r.items.filter(i=>i.checked).length;
  const meter=node("progress","patrolMeter");meter.max=r.items.length;meter.value=done;
  const summary=Object.keys(patrolNames).map(k=>[k,r.items.filter(x=>x.status===k).length]).filter(([,n])=>n).map(([k,n])=>patrolNames[k]+" "+n).join("　");
  const canRepeat=r.items.every(i=>runnable(device(i.device_id)));
  const repeat=(mode,label)=>button(label,()=>sheet(label,[
    pair(templateText(r.template),"保留原报告，生成新的巡视任务。"),
    patrolTemplateInfo(r.template)
  ],[["确认执行",async(_,key)=>{
    const next=await patrolSubmit({action:"repeat",id,mode},key);
    return ()=>patrolReport(next.id);
  }]]));
  const follow=async()=>{
    $("sheet").close();await refresh();if(!me||unavailable)return;
    change("findings");
    const matches=patrolData().issues.filter(f=>issue?f.id===issue:f.last_run===id&&!f.closed);
    if(matches.length===1)findingSheet(matches[0]);else if(matches.length>1){status="run:"+id;page=0;render();}
  };
  const list=node("div");
  let limit=20;
  function more(){
    list.replaceChildren();
    for(const x of r.items.slice(0,limit)){
      const details=node("details","patrolDetail"),label=node("summary"),body=node("div");
      label.append(patrolLine(pair(x.asset,time(x.checked)),patrolState(x.status)));
      const f=reportChecks(x);
      body.append(node("p","guide",f||"等待执行"),node("small","","部署 "+(x.deployment||"未知")+" · 快照 "+(x.result?.snapshot||"—")));
      for(const ref of x.result?.alerts||[]){
        const alarm=alerts.find(a=>a.alert_id===ref.id);
        if(alarm)body.append(button("关联告警 · "+(labels[ref.rule]||ref.rule),()=>timeline(alarm)));
      }
      details.append(label,body);details.open=r.items.length<=3;list.append(details);
    }
    if(limit<r.items.length)list.append(button("显示更多设备",()=>{limit+=40;more();}));
  }
  more();
  sheet(r.finished?"巡视报告":"巡视进度",[
    pair(templateText(r.template)+" · "+done+" / "+r.items.length,summary),meter,
    facts([["任务编号",r.id],["来源",patrolSources[r.source]+" · "+r.owner],["开始",time(r.created)],["完成",time(r.finished)]]),
    list,button("检查项及阈值",()=>sheet("执行时模板",[patrolTemplateInfo(r.template),sheetActions(reportBtn(id,"返回报告"))])),
    r.finished&&sheetActions(button("导出 CSV",()=>patrolCsv(id),""),
      canRepeat&&repeat("all","再次巡视"),
      r.items.some(x=>x.status==="failed")&&r.items.filter(x=>x.status==="failed").every(x=>runnable(device(x.device_id)))&&repeat("failed","重试失败项"),
      canRepeat&&r.items.some(x=>["warning","unknown","abnormal"].includes(x.status))&&repeat("issues","复查异常设备"),
      button(issue?"返回异常":"异常跟踪",follow,"primary"))
  ],[],"reports");
  if(!r.finished){
    const body=$("sheetBody");
    reportPoll=setTimeout(()=>{
      if($("sheet").open&&body===$("sheetBody")&&session===csrf)patrolReport(id,issue,body).catch(e=>{$("sheetError").textContent=e.message;});
    },1200);
  }else if(previous&&me)await refresh();
}
let patrolSequence=0;
function patrolCell(val){
  let s=String(val??"");
  if(/^[\s\u0000-\u001f]*[=+@-]/.test(s))s="'"+s;
  return '"'+s.replaceAll('"','""')+'"';
}
async function patrolCsv(id){
  const session=csrf,r=await api("/patrols/"+id+"/export",{});
  if(session!==csrf||!me)return;
  const rows=[["巡视编号","来源","发起人","模板","版本","设备编号","资产","部署","检查时间","结果","检查项","状态","依据","观测时间","告警编号","配置"]];
  for(const x of r.items){
    const entries=Object.entries(x.result.checks||{});
    if(!entries.length)entries.push(["", {state:x.status,detail:reportChecks(x)}]);
    for(const [k,c] of entries)rows.push([id,patrolSources[r.source],r.owner,r.template.name,r.template.version,x.device_id,x.asset,x.deployment,
      x.checked,patrolNames[x.status],patrolChecks[k],patrolNames[c.state],c.detail,c.at,c.alert,JSON.stringify(r.template.rules)]);
  }
  const a=node("a");
  a.href=URL.createObjectURL(new Blob(["\uFEFF"+rows.map(r=>r.map(patrolCell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));
  a.download="patrol-"+id+".csv";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
