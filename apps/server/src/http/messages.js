// The personal inbox and organization-level integrations have separate permissions.
Object.assign(messages, {
  invalid_channel:"请检查机器人完整地址、签名密钥或邮箱服务器和收发地址。",
  notice_key_missing:"通知密钥尚未配置，请联系部署人员。站内通知仍可使用。",
  notice_not_current:"渠道、策略或事件已变化，请刷新后核对。",
  notice_test_required:"请先发送测试，确认接收端接受后再启用。",
  notice_test_busy:"刚刚已发起投递，或渠道已更新。请稍后刷新查看结果。"
});
const noticeKinds = {wecom:"企业微信", dingtalk:"钉钉", email:"邮件"};
const noticeTopics = {alert:"告警与恢复",missed:"漏巡",transfer:"工单转派",approval:"审批",handover:"交接班"};
const noticePhases = {test:"渠道测试",fired:"设备告警",recovered:"告警恢复",overdue:"本班漏巡",incident:"故障工单转派",patrol:"巡视工单转派",
  pending:"待独立审批",second:"待第二人复核",approved:"审批通过",denied:"审批未通过",revoked:"审批已撤销",expired:"审批已过期",
  offered:"交班待签收",accepted:"接班已签收",withdrawn:"交接已撤回"};
const noticeStates = {queued:"等待投递",sending:"投递中",submitted:"接收端已接受",failed:"投递失败",unknown:"结果未知",cancelled:"已取消"};
const noticeReasons = {limit:"渠道限流",connect:"连接失败",unavailable:"渠道暂不可用",rejected:"请求被拒绝",provider:"请核对机器人设置",
  smtp_busy:"邮件服务繁忙",smtp_tls:"邮件加密连接失败",smtp_rejected:"请核对授权码与收发地址",config:"凭据不可用",invalid:"渠道格式错误",
  ambiguous:"请先向接收方核实",expired:"事件已失效或超时",changed:"渠道或策略已更新",quiet:"免打扰时段"};
const noticeTitle = n=> n.message ? noticeTopics[n.topic] : labels[n.rule]||n.rule;
const noticeObject = n=> device(n.device_id)?.name || n.device_id || (n.group_id ? groupName(n.group_id) : n.ref?.slice(0,12));
const noticePhase = n=> n.message ? noticePhases[n.phase]||n.phase : labels[n.kind];
function messageDetail(n){
  let label, go;
  if(n.topic==="approval"){
    label="查看审批";
    go=()=>{ const a=taskFor(n.ref); return a ? review(a) : change("approvals","",n.ref); };
  }else if(n.topic==="transfer"){
    label="查看工单";
    go=()=>n.phase==="patrol"?openIssue(n.ref):caseDetail(caseById(n.ref));
  }else{
    label=n.topic==="missed"?"查看本班进度":"查看交班";
    go=()=>{ const s=stage.board.shifts.find(x=>x.id===n.ref&&!x.restricted);return s?dutyReport(s):change("duty"); };
  }
  sheet(noticePhase(n),[
    facts([["关联编号",n.ref],["事件时间",time(n.at)],["阅读状态",n.read?"已读":"未读"],
      ...(n.device_id||n.group_id?[["关联对象",noticeObject(n)]]:[]),
      ...(n.amount?[["到期未巡",n.amount+" 台，当前剩余数量请查看本班进度"]]:[]),
      ...(["pending","second"].includes(n.phase)?[["审批截止",time(n.deadline)]]:[])]),
    sheetActions(button(label,go,"primary"))
  ],n.read?[]:[["标为已读",async(_,key)=>{
    await api("/messages",{action:"read",id:n.message},{key});
    return "已标为已读，业务状态未变更。";
  }]]);
}

let noticeTab="internal";
function noticeSwitch(key){noticeTab=key;change("routes");}
function messageButtons(actions){
  if(view!=="routes"||!stage.notices.channels)return;
  if(noticeTab==="jobs")actions.append(button("刷新投递记录",()=>refresh(),"primary"));
  else if(stage.notices.ready)actions.append(button("新增渠道",newChannel,"primary","plus"));
  else actions.append(badge("pending","外部通知待配置密钥"));
}
function messageTabs(tools){
  if(!stage.notices.channels)return;
  const tabs=row(),failed=stage.notices.jobs.filter(j=>["failed","unknown"].includes(j.status)).length;
  for(const [key,title] of [["internal","站内路由"],["channels","外部渠道"],["jobs","投递记录"+(failed?" · "+failed+" 条待核对":"")]]){
    const b=button(title,()=>noticeSwitch(key),"step"+(key===noticeTab?" active":""));
    b.setAttribute("aria-pressed",key===noticeTab);
    tabs.append(b);
  }
  tools.prepend(tabs);
}
const minuteText=m=>m==null?"":String(Math.floor(m/60)).padStart(2,"0")+":"+String(m%60).padStart(2,"0");
const noticeMinutes=t=>t?Number(t.slice(0,2))*60+Number(t.slice(3)):null;
function messageRows(add,matches){
  const {ready,channels,jobs}=stage.notices;
  if(noticeTab==="jobs"){
    for(const j of jobs){
      const state=noticeStates[j.status], phase=noticePhases[j.phase]||j.phase;
      if(!matches(j.channel,noticeKinds[j.kind],state,phase,noticeReasons[j.reason]))continue;
      add(pair(j.channel,noticeKinds[j.kind]),pair(phase,time(j.at)),
        row(badge(j.status==="submitted"?"active":j.retry?"firing":"pending",state),node("small","",noticeReasons[j.reason]||"")),
        pair(j.attempts+" 次",j.status==="queued"?"下次 "+time(j.next):time(j.updated)),
        ready&&j.retry?button("手动重试",()=>retryNotice(j)):"—");
    }
    return ["渠道","事件 / 发生时间","投递结果","尝试次数 / 更新时间","操作"];
  }
  for(const c of channels){
    const scope=c.group_id?groupName(c.group_id):"全组织", events=c.topics.map(k=>noticeTopics[k]).join("、");
    const state=c.enabled?"已启用":c.verified?"已停用":"待测试";
    if(!matches(c.name,noticeKinds[c.kind],state,scope,events))continue;
    add(pair(c.name,noticeKinds[c.kind]),badge(c.enabled?"active":c.verified?"disabled":"pending",state),
      pair(events||"未订阅",scope+(c.critical_only?" · 仅严重告警":"")),
      c.quiet_from==null?"不限制":minuteText(c.quiet_from)+" – "+minuteText(c.quiet_until),
      row(ready&&button("发送测试",()=>testChannel(c),c.verified?"link":"primary"),
        button("配置策略",()=>noticePolicy(c)),button("管理",()=>manageChannel(c))));
  }
  return ["渠道 / 类型","状态","订阅事件 / 范围","免打扰 · 北京时间","操作"];
}
function newChannel(){
  sheet("新增渠道",[
    node("p","guide","选择接收方式。保存后先发送测试，核对群聊或收件箱，再选择订阅事件并启用。"),
    ...Object.entries(noticeKinds).map(([k,label])=>row(button(label,()=>channelForm(k),""),
       node("small","",({wecom:"群机器人 Webhook",dingtalk:"群机器人，可使用加签",email:"SMTP 加密投递到单个邮箱或邮件组"})[k])))
  ]);
}
function channelForm(kind,c){
  const name=field("渠道名称","name",c?.name||"");
  name.lastChild.maxLength=48;
  function secret(label,key,optional=false){
    const f=field(label,key,"",null,"password");
    Object.assign(f.lastChild,{required:!optional,autocomplete:"new-password"});
    f.lastChild.dataset.sensitive="true";
    return f;
  }
  const mail=kind==="email",ding=kind==="dingtalk";
  sheet((c?"更换凭据":"新增渠道")+" · "+noticeKinds[kind],[
    node("p","guide",c?"将停用本渠道并取消排队投递，保存后需要重新测试和启用。":
      mail?"请填写邮件服务商提供的 SMTP 凭据。收件人可填写邮件组地址。":"从目标群的机器人设置复制完整 Webhook 地址。若启用关键词校验，请允许 Remote Ops。"),
    name,
    ...(mail?[row(field("SMTP 服务器","host","",stage.notices.hosts.map(x=>[x,x])),field("端口","port","465",[["465","465 · TLS"],["587","587 · STARTTLS"]])),
       field("SMTP 账号","user"),secret("SMTP 授权码","password"),
       field("发件地址","from","",null,"email"),field("收件地址","to","",null,"email")]:
      [secret("群机器人 Webhook 地址","url"),ding&&secret("加签密钥（开启加签时填写）","secret",true)]),
    node("small","","凭据加密保存，之后无法查看。请勿在名称中填写密钥或地址。")
  ],[["保存并停用",async({name,...fields},key)=>{
    if(mail)fields.port=Number(fields.port);
    else fields.url=fields.url.trim();
    if(!fields.secret)delete fields.secret;
    const result=await api("/messages",{action:"channel",name:name.trim(),id:c?.id,version:c?.version,destination:{kind,...fields}},{key});
    return ()=>{
      noticeSwitch("channels");
      const current=stage.notices.channels.find(x=>x.id===(c?.id||result.id));
      if(current)testChannel(current);
    };
  }]]);
}
function manageChannel(c){
  sheet("管理渠道 · "+c.name,[
    facts([["接收方式",noticeKinds[c.kind]],["最近测试通过",c.verified?time(c.verified):"未通过测试"],["最后修改",time(c.changed)]]),
    node("p","guide","归档将清除本渠道当前凭据，取消排队投递。已发出的请求无法撤回，投递历史保留。"),
    sheetActions(stage.notices.ready&&button("更换凭据",()=>channelForm(c.kind,c),""),
      button("归档渠道",()=>sheet("确认归档", [node("p","","将清除「"+c.name+"」凭据并停止后续通知。")],
        [["确认归档",async(_,key)=>{
          await api("/messages",{action:"archive",id:c.id,version:c.version},{key});
          return "已归档渠道。";
        },"danger"]]),"danger"))
  ]);
}

function testChannel(c){
  sheet("发送测试 · "+c.name,[
    node("p","guide","确认后将向该"+noticeKinds[c.kind]+"渠道发送一条真实测试消息，免打扰时段也会发送。测试不会启用策略。"),
    node("small","","请核对接收端是否正确。每次投递结束后需等待 10 秒才能再次测试。")
  ],[["确认发送",async(_,key)=>{
    const job=await api("/messages",{action:"test",id:c.id,version:c.version},{key});
    return ()=>watchTest(c,job.id);
  }]]);
}
async function watchTest(c,id){
  const mark=node("p","guide","正在等待接收端响应，可关闭窗口后到「投递记录」查看。"),session=csrf;
  sheet("测试投递 · "+c.name,[mark,sheetActions(button("查看投递记录",()=>noticeSwitch("jobs"),""))]);
  for(let i=0;i<25;i++){
    if(session!==csrf||!me||!mark.isConnected||!$("sheet").open)return;
    const job=stage.notices.jobs.find(j=>j.id===id);
    if(job&&(!["queued","sending"].includes(job.status)||job.reason==="limit"||job.attempts>1)){
      const latest=stage.notices.channels.find(x=>x.id===c.id);
      if(job.status==="submitted"&&latest?.verified){
        return sheet("接收端已接受",[node("p","guide","请到目标群或邮箱确认收到测试消息。启用前请核对订阅范围和接收人。"),
          sheetActions(button("配置策略",()=>noticePolicy(latest),"primary"))]);
      }
      mark.textContent=[noticeStates[job.status],noticeReasons[job.reason],job.status==="queued"&&"下次尝试 "+time(job.next)].filter(Boolean).join(" · ");
      return;
    }
    await new Promise(resolve=>setTimeout(resolve,1000));
    if(session!==csrf||!me||!mark.isConnected||!$("sheet").open)return;
    try{
      const snapshot=await api("/messages");
      if(session!==csrf||!me||!mark.isConnected||!$("sheet").open)return;
      stage.notices=snapshot;
      if(view==="routes")render();
    }catch{
      mark.textContent="暂时无法查询结果。请刷新投递记录，避免重复发送。";
      return;
    }
  }
  mark.textContent="仍在等待渠道响应。请稍后刷新投递记录。";
}
function retryNotice(j){
  sheet("手动重试",[facts([["渠道",j.channel],["事件",noticePhases[j.phase]],["时间",time(j.at)],["结果",noticeStates[j.status]]]),
    node("p","guide","请先核实接收方尚未收到。再次投递可能产生重复消息。")],
    [["确认重试",async(_,key)=>{
      await api("/messages",{action:"retry",id:j.id},{key});
      return "已重新排队，稍后刷新投递记录查看结果。";
    }]]);
}
function noticePolicy(c){
  const select=field("范围","group_id",c.group_id||"*",[["*","全组织"],...stage.flow.routes.map(r=>[r.group_id,groupName(r.group_id)])]);
  if(c.group_id&&!select.lastChild.value)select.lastChild.add(new Option(c.group_id,c.group_id,true,true));
  const topics=row(),checks={};
  for(const [key,text] of Object.entries(noticeTopics)){
    const label=node("label","pick"),check=node("input");
    check.type="checkbox"; check.name=key; check.checked=c.topics.includes(key);
    checks[key]=check;
    label.append(check,text);
    topics.append(label);
  }
  const update=()=>{
    for(const k of ["approval","handover"]){
      checks[k].disabled=select.lastChild.value!=="*";
      if(checks[k].disabled)checks[k].checked=false;
    }
  };
  select.lastChild.onchange=update;update();
  const toggle=field("策略状态","enabled",c.enabled?"on":"off",[
    ["off","停用"],...(stage.notices.ready&&c.verified?[["on","启用"]]:[])]);
  function clockField(label,name){
    const f=field(label,name,minuteText(c[name]),null,"time");
    f.lastChild.required=false;
    f.lastChild.oninput=()=>{if($("sheetError").textContent===timeError)$("sheetError").textContent="";};
    return f;
  }
  const timeError="请同时填写不同的开始和结束时间，或同时留空。";
  sheet("配置策略 · "+c.name,[
    !c.verified&&node("p","guide","可先保存订阅。发送测试并通过后才能启用。"),
    row(toggle,select),pair("订阅事件","审批和交接班涉及跨组事项，仅支持全组织。"),topics,
    field("告警级别","level",c.critical_only?"critical":"any",[["any","所有级别"],["critical","仅严重告警及其恢复"]]),
    row(clockField("免打扰开始（北京时间）","quiet_from"),clockField("结束（可跨天）","quiet_until")),
    node("small","","时间留空表示全天接收。免打扰期间延后投递，严重告警及其恢复立即发送。"),
    node("p","guide","保存后仅对新事件生效，旧策略尚未发出的消息会取消。接收方可能看到组织、账号与设备编号。请避免与旧版 Webhook 重复订阅。")
  ],[["保存策略",async(f,key)=>{
    const enabled=f.enabled==="on",selected=Object.keys(checks).filter(k=>f[k]);
    if(enabled&&!selected.length)throw Error("请至少勾选一种订阅事件。");
    if((f.quiet_from||f.quiet_until)&&(!f.quiet_from||!f.quiet_until||f.quiet_from===f.quiet_until))
      throw Error(timeError);
    await api("/messages",{action:"policy",id:c.id,version:c.version,enabled,topics:selected,critical_only:f.level==="critical",
      group_id:f.group_id==="*"?null:f.group_id,quiet_from:noticeMinutes(f.quiet_from),quiet_until:noticeMinutes(f.quiet_until)},{key});
    return ()=>{noticeSwitch("channels");show("策略已保存，渠道已"+(enabled?"启用。":"停用。"));};
  }]]);
}
