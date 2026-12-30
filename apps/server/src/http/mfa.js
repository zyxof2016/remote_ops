// The enrollment secret is rendered locally. Never send it to a QR service.
let personalFactor = null;
Object.assign(messages, {
  mfa_required: "请使用本人验证器的六位动态码。",
  mfa_invalid: "动态码错误、已用或已过期。请等待新的动态码，核对手机时间后重试。",
  mfa_unavailable: "当前认证方式未启用本地动态码，请联系平台管理员。",
  mfa_bound: "已绑定动态码，请刷新查看安全设置。",
  inspection_denied: "请先绑定个人动态码，并确认设备、部署和申请资格仍有效。",
});
const nomination = d => personalFactor?.devices?.find(x => x.device_id === d?.device_id &&
  x.deployment_id === d.deployment_id && Date.parse(x.valid_until) > workTime());
const inspectionReady = d => !!nomination(d) && d.state === "enabled" && d.link === "online" &&
  d.freshness === "fresh" && !d.degraded;
function otpInput() {
  const f = field("验证器动态码", "code");
  Object.assign(f.lastChild, {inputMode:"numeric", autocomplete:"one-time-code",
    maxLength:6, pattern:"[0-9]{6}", placeholder:"输入六位数字"});
  return f;
}
function securitySwitch(label, description, checked, action, locked = false) {
  const toggle = button(checked ? "已开启" : "已关闭", action, "");
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-label", label);
  toggle.setAttribute("aria-checked", String(checked));
  toggle.disabled = locked;
  const line = node("div", "factorSwitch");
  line.append(pair(label, description), toggle);
  return line;
}
function currentPassword() {
  const input=field("本人当前密码","password","",null,"password");
  input.lastChild.autocomplete="current-password";
  input.lastChild.maxLength=1024;
  return input;
}
function loginSecurity() {
  const {enabled, required, policy_version} = personalFactor;
  const changePolicy = () => sheet(required ? "取消全员强制 MFA" : "强制全员开启 MFA",[
    facts([["组织",me.org_id],["操作人",me.user_id]]),
    node("p","guide",required ? "取消后，已绑定用户登录仍须动态码，个人可自行关闭。受控巡检仍须二次验证。" :
      "未绑定用户的本地登录会话将失效，再登录时须先扫码绑定。已绑定用户不能自行关闭。请确认员工能使用验证器。"),
    currentPassword(),otpInput()
  ],[[required ? "确认取消强制" : "确认强制开启",async data=>{
    const result=await api("/auth/mfa/policy",{...data,version:policy_version,required:!required});
    return result.required ? "已强制开启登录 MFA，结束未绑定会话 "+result.ended_sessions+" 个。" : "已允许个人管理登录 MFA，原有绑定保留。";
  },"danger"]],"users");
  sheet("登录安全 · "+me.org_id,[
    securitySwitch("强制全员开启 MFA","仅适用于当前组织的本地密码登录。",required,changePolicy,!enabled),
    node("p","guide",required ? "所有用户登录时必须验证动态码。未绑定的用户须先完成绑定。" :
      "用户可在「个人安全」中选择是否开启 MFA。受控巡检始终需要本人动态码。"),
    !enabled && node("p","guide","修改组织策略前，请先为本人绑定验证器。"),
    !enabled && sheetActions(button("绑定本人验证器",bindPersonal,"primary"))
  ],[],"users");
}
function personalSecurity() {
  const {enabled,locked} = personalFactor;
  const required = locked || personalFactor.required;
  sheet("个人安全 · 动态码",[
    facts([["当前账号",me.org_id+" / "+me.user_id]]),
    securitySwitch("个人登录 MFA",!orgHome()?"请在主组织 "+orgDirectory()?.home_org+" 管理统一账号的验证器。":required ? "组织策略或平台权限要求启用 MFA，无法自行关闭。" :
      enabled ? "登录时需要密码和验证器动态码。" : "开启后，登录时需额外验证动态码。",
      enabled,enabled ? disablePersonal : bindPersonal,!orgHome() || (required && enabled)),
    node("p","guide","进入受控巡检时，还需要一组新的本人动态码。验证器丢失时，可在登录验证页申请恢复。")
  ],[],"users");
}
function disablePersonal() {
  sheet("关闭个人登录 MFA",[
    node("p","guide","关闭会解除统一账号的验证器绑定，退出关联组织的登录并撤销原巡检审批。再次巡检前需重新绑定。"),
    currentPassword(),otpInput()
  ],[["解除绑定并退出",async f=>{
    await api("/auth/mfa",{action:"disable",...f});
    clearSession();
    $("loginError").textContent="已解除绑定，请重新登录。";
  },"danger"]],"users");
}
function bindPersonal() {
  sheet("开启个人登录 MFA",[
    node("p","guide","准备好支持 TOTP 的验证器。核验当前密码后，用本人手机扫码。"),
    currentPassword()
  ],[["下一步",async f=>{
    const token=csrf, form=$("edit").onsubmit;
    const enrollment=await api("/auth/mfa",{action:"begin",password:f.password});
    if (me && csrf===token && form===$("edit").onsubmit && $("sheet").open) bindFactor(enrollment);
  }]],"users");
}
function factorImage({width,qr,secret}) {
  const canvas=node("canvas","factorQr"), ctx=canvas.getContext("2d");
  const scale=6;
  canvas.width=canvas.height=(width+8)*scale;
  canvas.setAttribute("aria-label","本人验证器绑定二维码");
  ctx.fillStyle="#fff";
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle="#000";
  for(let i=0;i<qr.length;i++) if(qr[i]==="1")
    ctx.fillRect((i%width+4)*scale,(Math.floor(i/width)+4)*scale,scale,scale);
  const manual=node("details","factorManual");
  manual.append(node("summary","","无法扫码？查看手动密钥"),node("code","",secret),
    node("small","muted","时间型 · SHA1 · 6 位 · 30 秒"));
  return {canvas,manual};
}
function bindFactor(enrollment,recovery=null) {
  const {canvas,manual}=factorImage(enrollment);
  sheet(recovery?"验证新设备":"绑定验证器",[
    node("p","guide","用验证器扫描二维码，5 分钟内完成验证。仅限本人查看，切勿转发或截图。"),
    canvas, manual, recovery&&field("再次核验当前密码","password","",null,"password"),otpInput(),
  ],[[recovery?"提交恢复申请":"确认绑定",async f=>{
    if(recovery){
      const result=await api("/auth/recovery",{...recovery,...f});
      const message="新验证器已核验，仍需两人复核。请本人向审批人分别核对 "+result.ticket+"，截止 "+time(result.redeem_by)+"。通过后使用新动态码登录。";
      resetLogin(true);
      $("loginError").textContent=message;
      if($("sheet").open)sheet("已提交恢复申请",[node("p","guide",message),facts([["申请编号",result.approval_id]])],[],"users");
      return;
    }
    await api("/auth/mfa",{action:"confirm",code:f.code});
    return "动态码已绑定。进入受控巡检时，请使用下一组动态码。";
  }]],"users");
  const expiry=setTimeout(()=>{if(canvas.isConnected) $("sheet").close()},300000);
  $("sheet").addEventListener("close",()=>{clearTimeout(expiry);canvas.width=0;manual.replaceChildren()}, {once:true});
}
function requestInspection(d) {
  const c=nomination(d);
  if(!c || !inspectionReady(d)) return show("设备或申请资格暂不可用，请刷新核对。",true);
  if(!personalFactor.enabled) return bindPersonal();
  const level=field("授权范围","inspection_level","routine",[
    ["routine","基础巡检 · 1 人审批 · 15 分钟"],
    ["extended","扩展巡检 · 2 人审批 · 5 分钟"],
  ]);
  const detail=node("p","guide");
  function explain(){
    detail.textContent=(level.lastChild.value==="extended"?"巡检、设备概况、性能指标与探针状态。":"仅读取 Agent 的巡检快照和探针状态。")+
      "每次进入都须本人验证。全程记录操作和结果，禁止主机登录、文件交付和服务变更。";
  }
  level.onchange=explain;
  explain();
  const end=Math.min(workTime()+4*3600000,Date.parse(c.valid_until)-1000);
  const id="CHECK-"+new Date().toISOString().slice(0,16).replace(/\D/g,"")+"-"+crypto.randomUUID().slice(0,4);
  const no=ticket();
  no.querySelector("input").value=id;
  no.lastChild.readOnly=true;
  sheet("申请受控巡检",[
    facts([["设备",d.asset_code],["申请人",me.user_id],["审批与执行截止",time(end)]]),
    level,detail,no,reason()
  ],[["提交巡检申请",async(f,key)=>{
    const extended=f.inspection_level==="extended", minutes=extended?5:15;
    const now=workTime();
    if(end-now<minutes*60000) throw Error("剩余申请时间不足，请联系管理员核对申请时限。");
    return trackedRequest(await api("/approvals",{
      action:"remote_session",ticket:f.ticket,reason:f.reason,redeem_by:iso(end),authorized_until:iso(end),
      targets:[{device_id:d.device_id,device_version:d.version,deployment_id:d.deployment_id}],
      parameters:{purpose:"workbench",starts_at:iso(now),minutes,inspection_level:f.inspection_level,
        actions:extended?["inspection","overview","metrics","services"]:["inspection"]}
    },{key}));
  }]],"remote");
}
function enterInspection(s,a,d) {
  sheet("验证本人身份", [
    facts([["设备",d.asset_code],["申请单",a.ticket],["账号",a.applicant],["授权范围",planLabel(a.parameters)]]),
    node("p","guide","请使用一组新的动态码。登录或绑定时已用的动态码不能重复使用。"),otpInput()
  ],[["验证并进入",async (f,key)=>{
    await api(workPath(a),{action:"join",code:f.code},{key});
    if(station===s) s.joined=true;
    return async()=>{ if(station===s) await stationSync(s); };
  }]],"remote");
}
$("myFactor").onclick = personalSecurity;
$("sheet").addEventListener("close",()=>{
  if (!$("sheet").open && $("fields").querySelector('[name="code"],[name="password"]')) {
    $("fields").replaceChildren();
    $("edit").onsubmit=null;
  }
});
