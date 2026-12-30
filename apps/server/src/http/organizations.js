// The server supplies the authenticated membership set. Switching rotates the
// cookie, then discards the entire previous organization's in-memory page.
Object.assign(messages,{
  account_unavailable:"账号编号与用户名不匹配，或主账号不可用。请向本人核对。",
  member_collision:"当前组织已有同名成员。请核对成员身份，不能覆盖或自动合并。",
  owner_mfa:"首位管理员须在主组织绑定个人动态码。",
  organization_in_use:"无法停用当前组织、平台管理组织或有设备、关联账号、进行中审批的组织。",
  shared_account:"统一账号不能通过组织邀请重置密码。请由本人在主组织维护。",
  home_required:"请切换到主组织管理统一账号的密码和验证器。",
  finish_work:"请先结束当前在线运维会话。",
  mfa_enrollment_required:"该组织要求动态码，请先在主组织的个人安全中绑定。",
  session_changed:"登录组织已变化，请刷新页面。"
});
const orgDirectory=()=>stage?.directory;
const orgName=o=>o?.name&&o.name!==o.org_id?o.name+" · "+o.org_id:o?.org_id||"";
const orgHome=()=>orgDirectory()?.home_org===me?.org_id;
const manageOrgs=()=>!!orgDirectory()?.platform_until;
const ownOrg=()=>orgDirectory()?.items.find(o=>o.org_id===me.org_id);
const orgChannel=typeof BroadcastChannel==="function"?new BroadcastChannel("remote-ops-session"):null;
if(orgChannel)orgChannel.onmessage=()=>{
  if(!me)return;
  clearSession();
  history.replaceState(null,"","/console#organizations");
  location.reload();
};
function showOrganizations(){
  const dir=orgDirectory();
  const active=dir.items.filter(o=>o.member);
  sheet("切换组织",[
    pair("当前组织",orgName(ownOrg())),
    ...active.filter(o=>o.org_id!==me.org_id).map(o=>{
      const line=node("div","factorSwitch");
      line.append(pair(o.name,o.org_id+(o.required?" · 强制 MFA":"")),button("切换",()=>switchOrg(o),""));
      return line;
    }),
    active.length===1&&node("p","guide","当前账号只有一个可进入的组织。加入其他组织并完成授权后即可切换。"),
    sheetActions(button("我的账号编号",accountCard),button("组织管理",()=>change("organizations"),"primary"))
  ],[],"organizations");
}
function accountCard(){
  const d=orgDirectory();
  sheet("我的统一账号",[
    facts([["用户名",me.user_id],["账号编号",d.account_id],["主组织",d.home_org],["当前组织",me.org_id]]),
    node("p","guide","请仅将用户名和账号编号提供给目标组织管理员。不同组织共用本人密码和验证器，角色分别授权。不要提供密码、二维码或动态码。"),
    sheetActions(button("复制账号编号",async()=>{
      await navigator.clipboard.writeText(d.account_id);
      $("sheetError").textContent="账号编号已复制。";
    },"primary"),button("切换组织",showOrganizations))
  ],[],"organizations");
}
function switchOrg(o){
  if(personalFactor?.enabled!==true&&o.required){
    sheet("需要个人动态码",[
      node("p","guide","请先回主组织绑定验证器，再切换至 "+orgName(o)+"。"),
      sheetActions(orgHome()?button("个人安全",personalSecurity,"primary"):button("切换组织",showOrganizations,"primary"))
    ],[],"organizations");
    return;
  }
  sheet("确认切换组织",[
    facts([["当前组织",orgName(ownOrg())],["目标组织",orgName(o)],["用户名",me.user_id]]),
    node("p","guide","切换后将清空本页数据，其他标签页也将刷新。请使用本人最新的验证信息。"),
    personalFactor?.enabled?otpInput():currentPassword()
  ],[["确认切换",async f=>{
    await api("/organizations/switch",{...f,org_id:o.org_id});
    clearSession();
    $("signin").hidden=true;
    orgChannel?.postMessage("switch");
    history.replaceState(null,"","/console#organizations");
    location.reload();
  }]],"organizations");
}
function orgStep(action){
  if(!personalFactor?.enabled)return personalSecurity();
  action();
}
function createOrganization(){
  const dir=orgDirectory();
  sheet("新建组织",[
    field("组织名称","name"),field("组织编码（创建后固定）","org_id"),
    node("p","guide","仅创建空组织，默认强制 MFA。首位管理员获得一年组织安全管理员权限。默认由本人担任，也可填写另一位已绑定 MFA 的账号和编号。"),
    field("首位管理员用户名","user_id",me.user_id),
    field("管理员账号编号","account_id",dir.account_id),
    reason(),otpInput()
  ],[["确认创建",async(f,key)=>{
    const res=await api("/organizations",{...f,action:"create"},{key});
    return ()=>{query="";page=0;render();show("组织 "+res.org_id+" 已创建。首位管理员可切换进入并配置成员。");};
  }]],"organizations");
}
function updateOrg(o,action){
  const label={rename:"修改名称",enable:"启用组织",disable:"停用组织"}[action];
  sheet(label,[
    facts([["组织",orgName(o)]]),
    action==="rename"?field("组织名称","name",o.name):node("p","guide",action==="disable"?
      "将结束该组织的登录并禁止进入。历史记录和授权保留。使用中的设备和未完成的审批会阻止停用。":
      "重新开放登录，未过期的成员授权将恢复可用。"),
    reason(),otpInput()
  ],[["确认"+label,async(f,key)=>{
    await api("/organizations",{...f,action,org_id:o.org_id,revision:o.revision},{key});
    return label+"成功。";
  },action==="disable"?"danger":"primary"]],"organizations");
}
function addMember(){
  const initial=!stage.accounts.initialized;
  sheet("关联已有账号",[
    node("p","guide","请本人在「组织管理 → 我的账号编号」核对身份。关联后仍由主组织维护密码和验证器。同名账号不会自动合并。"),
    field("用户名","user_id"),field("账号编号","account_id"),
    initial?field("初始授权","initial","no",[["no","仅关联，后续审批授权"],["yes","初始化首位审批人 · 一年"]]):node("small","","仅添加成员，须另行申请并执行角色授权。"),
    reason(),otpInput()
  ],[["确认关联",async({initial,...f},key)=>{
    await api("/organizations/members",{...f,first_approver:initial==="yes"},{key});
    return ()=>{change("users","",f.user_id);show(initial==="yes"?"首位审批人已就绪。":"已关联，点击「申请授权」继续。");};
  }]],"users");
}
function organizationButtons(bar){
  const dir=orgDirectory();
  $("orgMenu").hidden=!dir;
  $("compactOrg").hidden=!dir;
  if(!dir)return;
  $("org").textContent=ownOrg()?.name||me.org_id;
  $("org").title=me.org_id;
  $("compactOrg").textContent=$("org").textContent+" ▾";
  $("myPassword").hidden=!orgHome();
  if(view==="users"&&personalFactor?.available)bar.append(button("关联已有账号",()=>orgStep(addMember),""));
  if(view!=="organizations")return;
  const guide=$("journey");
  guide.replaceChildren(pair(manageOrgs()?"平台管理员 · "+time(dir.platform_until)+" 到期":orgRole("security_admin")?"组织安全管理员":"组织成员",
    "主组织 "+dir.home_org+" · 当前组织 "+me.org_id+" · "+dir.items.filter(o=>o.member).length+" 个可进入组织"),
    button("我的账号编号",accountCard),button("切换组织",showOrganizations));
  if(orgRole("security_admin")){
    bar.append(button("组织成员",()=>change("users"),""));
    if(personalFactor?.available)bar.append(button("登录安全",loginSecurity,""));
  }
  if(manageOrgs())bar.append(button("新建组织",createOrganization,"primary","plus"));
}
function organizationRows(add,matches){
  for(const o of orgDirectory().items){
    const current=me.org_id===o.org_id;
    if(!matches(o.org_id,o.name))continue;
    add(pair(o.name,o.org_id),badge(o.enabled?"active":"disabled",o.enabled?"启用":"停用"),
      o.required?"强制开启":"个人自选",current?"当前组织":o.member?"已授权":"无业务权限",
      row(!current&&o.member&&button("切换",()=>switchOrg(o)),
          current&&orgRole("security_admin")&&button("成员",()=>change("users")),
          manageOrgs()&&button("改名",()=>updateOrg(o,"rename")),
          manageOrgs()&&!current&&button(o.enabled?"停用":"启用",()=>updateOrg(o,o.enabled?"disable":"enable"),o.enabled?"link danger":"link")));
  }
  return ["名称 / 编码","状态","登录 MFA","我的访问","操作"];
}
$("orgMenu").onclick=$("compactOrg").onclick=showOrganizations;
