const repairActions = { recheck: "健康复查", diagnose: "只读诊断", restart: "应用自重启（旧接口）", service_start:"启动已停止服务", service_restart:"重启运行异常服务", service_recover:"按状态恢复服务" };
const repairStates = { queued: "等待领取", issued: "等待回执", observing: "恢复验收中", passed: "验收通过", failed: "未通过", unconfirmed: "需人工核实", skipped: "未执行" };
const repairOutcomes = { healthy: "复查正常", unhealthy: "复查异常", accepted: "已接受请求", refused: "未接受请求", unknown: "结果未知" };
const readiness = (d) => stage.repairs.find((r) => r.device_id === d.device_id);
const repairLabel = (p) => p.name + " · v" + p.version + " · " + repairActions[p.action] + " · " + p.probe + (p.service ? " → " + p.service : "");
const repairPending = (c) => c.job && !c.job.ended_at;
const unitStates={running:"运行中",stopped:"已停止",failed:"启动失败",pending:"状态切换中",unknown:"未知",disabled:"已禁用"};
const unitResults={started:"已启动",restarted:"已重启",already_healthy:"已恢复，跳过",not_running:"尚未运行",already_running:"已在运行",busy:"状态切换中",denied:"权限不足",unavailable:"无法查询",disabled:"服务已禁用",dependency:"存在依赖风险",cooldown:"五分钟冷却中",expired:"许可过期",failed:"操作失败",uncertain:"需人工核实"};
const serviceAliases=r=>[...new Set([...Object.keys(r.probes),...Object.keys(r.native||{})])];
function supports(r,probe,action,service) {
  if(!action.startsWith("service_")) return !service && Object.hasOwn(r.probes,probe) && (action!=="restart"||r.probes[probe]);
  const v=r.native?.[probe];
  if(!v || v.service!==service) return false;
  if(action==="service_start") return v.start;
  return v.restart && v.has_probe && (action==="service_restart" || (action==="service_recover" && v.start));
}
const availablePlans=r=>r?.ready?r.plans.filter(p=>p.enabled&&supports(r,p.probe,p.action,p.service)):[];
const applicablePlan=(r,p)=>{
  if(!p.service) return true;
  const state=r.native[p.probe].state;
  if(state==="running") return p.action!=="service_start";
  return ["stopped","failed"].includes(state)&&p.action!=="service_restart";
};
function serviceBindings(r){
  return Object.entries(r?.native||{}).map(([alias,v])=>facts([
    [alias,v.service],["服务管理器",v.manager==="scm"?"Windows SCM":"Linux systemd"],
    ["最近状态",unitStates[v.state]+(v.pid?" · PID "+v.pid:"")+(r.ready?"":" · 已过期")],
    ["健康依据",v.has_probe?"进程和本机 HTTP 探针":"进程运行状态"],
    ["本机配置",[v.start&&"启动",v.restart&&"重启"].filter(Boolean).join("、")||"只读"],
    ["权限检查",v.blocked?unitResults[v.blocked]:v.manager==="scm"?"SCM 访问检查完成":"由 systemd 在执行时核验"]
  ]));
}
function repairRows(add, matches) {
  for (const r of stage.repairs) {
    const d = device(r.device_id);
    if (!d || !matches(d.name, d.asset_code, r.version, ...serviceAliases(r), ...Object.values(r.native||{}).map(v=>v.service), ...r.plans.map(repairLabel))) continue;
    const allowed = Object.keys(r.probes).filter(k => r.probes[k]);
    add(pair(d.name, d.asset_code), r.version,
      pair(r.ready ? "已连接" : "未就绪", r.last_seen ? time(r.last_seen) : "未收到能力上报"),
      pair(availablePlans(r).length + " 项可用", Object.keys(r.native||{}).length ? Object.keys(r.native).length+" 个原生服务" : allowed.length ? "应用自重启 " + allowed.join("、") : "仅限只读"),
      row(button("查看方案", () => repairList(d)), button("接入检查", () => repairGuide(d))));
  }
  return ["设备", "Agent", "处置通道", "方案 / 本地授权", "操作"];
}
function repairGuide(d) {
  const r = readiness(d);
  sheet("自动处置接入检查", [
    facts([["设备", d.name], ["Agent", r?.version || d.agent_version], ["处置通道", r?.ready ? "已连接" : "未就绪"],
      ["本机探针", Object.keys(r?.probes || {}).join("、") || "未上报"],
      ["旧接口重启", Object.entries(r?.probes || {}).filter(([,ok]) => ok).map(([k]) => k).join("、") || "无"]]),
    ...serviceBindings(r),
    node("p","guide","原生服务需要 0.2.7 及以上。先完成升级验收，核对 OPS_REPAIR_PIN，在设备上用 OPS_NATIVE_SERVICES 绑定服务别名和允许动作，按单个服务配置 polkit 或 SCM 权限。用 --service-check 核对后在维护窗口重启 Agent。"),
    node("p","guide","在服务健康中登记同名探针。仅启动可直接检查进程。重启或按状态恢复还需 OPS_PROBES 配置同名本机健康检查。按状态恢复只在停止时启动，运行异常时重启。"),
    node("p","muted","0.2.6 的应用自重启方案可继续使用，仍需业务服务提供本地接口，并在本机配置独立的 OPS_RESTART_TOKENS。不要在控制台填写密钥。"),
    row(canView("releases") && button("升级迁移",()=>migrationGuide(d)),button("服务健康",()=>serviceDetail(d)),refreshRecord("刷新接入",()=>repairGuide(device(d.device_id)))),
    r?.ready && button("查看方案",()=>repairList(d))
  ]);
}
function repairList(d) {
  const r=readiness(d), edit=can("monitoring_admin",d);
  const items=[facts([["设备", d.name],["可用方案", availablePlans(r).length],["执行条件","当前设备的服务异常工单经独立审批后执行一次"]]),
    ...serviceBindings(r),sheetActions(button("接入检查",()=>repairGuide(d)),button("服务授权",()=>serviceAccess(d)),edit && r.ready && serviceAliases(r).length>0 && button("新建方案",()=>editRepair(d),"primary"))];
  for(const p of r.plans){
    items.push(pair(repairLabel(p), !p.enabled ? "已停用" : availablePlans(r).includes(p) ? "可申请" : "等待设备或本地授权"));
    if (edit) {
      const matches = r.ready && supports(r,p.probe,p.action,p.service);
      items.push(row((!p.enabled || matches) && button("编辑名称",()=>editRepair(d,p)),
        (p.enabled || matches) && button(p.enabled?"停用":"启用",()=>editRepair(d,p,true)),
        !p.enabled && !matches && node("small","muted","设备尚未上报匹配的授权，暂不可启用。")));
    }
  }
  if(!r.plans.length) items.push(node("p","muted","尚未创建方案。处置通道连接后由监控管理员按服务设置。"));
  sheet("处置方案 · "+d.name,items);
}
function editRepair(d,p,toggle=false,alias=null) {
  const r=readiness(d), choices=[];
  for(const probe of serviceAliases(r).filter(k=>!alias||k===alias)) for(const [action,label] of Object.entries(repairActions)){
    const service=action.startsWith("service_")?r.native?.[probe]?.service:null;
    if((!alias||service) && supports(r,probe,action,service) && !r.plans.some(x=>x.probe===probe && x.action===action && (x.service??null)===service)) choices.push([probe+"/"+action,probe+" · "+label+(service?" · "+service:"")]);
  }
  const title=toggle?(p.enabled?"停用方案":"启用方案"):p?"编辑方案":"新建方案";
  if(!p&&!choices.length) return sheet(title,[node("p","guide","当前没有可新增的动作，请核对本机授权或启用匹配的已有方案。"),button("返回方案",()=>repairList(d))]);
  sheet(title,[
    p?facts([["当前方案",repairLabel(p)]]):field("服务与动作","target","",choices),
    !toggle && field("方案名称","name",p?.name || ""),
    node("p","guide","更改会生成新版本，旧版未签发的任务无法执行。停用不撤销已签发的许可。系统不接受脚本或命令。")
  ],[[toggle?title:"保存方案",async(f,key)=>{
    const [probe,action]=p?[p.probe,p.action]:f.target.split("/");
    const service=p?p.service:action.startsWith("service_")?r.native[probe].service:null;
    await api("/remediation",{device_id:d.device_id,plan_id:p?.plan_id,version:p?.version||0,probe,action,service:service||undefined,name:toggle?p.name:f.name,enabled:toggle?!p.enabled:p?.enabled??true},{key});
    return ()=>repairList(device(d.device_id));
  }]]);
}
function requestAutomatic(c,plans) {
  const d=device(c.device_id);
  sheet("申请自动处置",[
    facts([["工单",c.id],["设备",d.name],["服务",c.dimension]]),
    field("审批后执行一次","plan_id","",plans.map(p=>[p.plan_id,repairLabel(p)])),
    node("p","guide","执行前再次复查。若已恢复则跳过操作。只读动作不会修复故障。超时或结果未知时禁止自动重试，验收通过后由负责人结单。"),
    reason()
  ],[["提交自动处置申请",(f,key)=>{
    const {plan_id,version,name,probe,action,service}=plans.find(p=>p.plan_id===f.plan_id);
    return apply("remediation",d,{incident_id:c.id,version:c.version,plan:name,automatic:{plan_id,version,name,probe,action,service:service||undefined}},{...f,ticket:c.id},key);
  }]]);
}
function repairFacts(c){
  const j=c.job, r=j?.report;
  return facts([["自动处置",repairLabel(c.automatic)],["执行状态",j?repairStates[j.state]:"等待审批结果"],
    ...(j?[["说明",j.reason],["领取许可",j.issued_at?time(j.issued_at):"未签发"],
      ["设备回执",r?repairOutcomes[r.outcome]+" · "+r.elapsed_ms+" ms"+(r.http?" · HTTP "+r.http:""):"未收到"],
      ...(r?.native?[["原生处置",unitResults[r.native.result]],["状态变化",unitStates[r.native.before]+" → "+unitStates[r.native.after]],["进程 PID",(r.native.prior_pid||"无")+" → "+(r.native.pid||"无")]]:[]),
      ["连续健康采样",Math.min(j.checks,3)+" / 3"],["验收心跳",j.evidence?.heartbeat?time(j.evidence.heartbeat):"待核实"],
      ["执行部署",j.deployment_id]]:[])]);
}
