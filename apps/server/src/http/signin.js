// The password is cleared as soon as verification starts. Only the opaque,
// short-lived proof remains in this page, never in a URL or browser storage.
let signInProof = null, signInExpiry, signInGeneration = 0;
const loginHint = "使用账号和密码登录，系统会自动匹配可用组织。";
// Keep the credential form out of view for the entire session bootstrap,
// including retries. Only clearSession() returns to the sign-in form.
function showEntry(error = null) {
  $("login").hidden = true;
  $("entry").hidden = $("signin").hidden = false;
  $("entry").toggleAttribute("data-busy", !error);
  $("entryTitle").textContent = csrf
    ? error ? "控制台加载失败" : "正在进入控制台"
    : error ? "无法确认登录状态" : "正在确认登录状态";
  $("entryHint").textContent = csrf
    ? error ? "登录已成功，重试时无需再次验证。" : "正在加载账号权限和设备数据。"
    : error ? "请检查网络连接后重试。" : "正在连接平台，请稍候。";
  $("entryError").textContent = error?.message || "";
  $("entryActions").hidden = !error;
  $("entryExit").hidden = !csrf;
  $("entryRetry").textContent = csrf ? "重试加载" : "重试连接";
  if (error) $("entryRetry").focus();
}
async function enterConsole() {
  showEntry();
  resetLogin();
  await loadRoute();
}
$("entryRetry").onclick = () => csrf ? enterConsole() : resume();

function resetLogin(keepUser = false) {
  if (!$("signInAction")) return; // Enterprise login uses its own page.
  ++signInGeneration;
  clearTimeout(signInExpiry);
  signInProof = null;
  const f = $("login").elements;
  if (!keepUser) f.user_id.value = "";
  f.password.value = f.code.value = "";
  f.user_id.disabled = f.password.disabled = false;
  $("loginCredentials").hidden = $("activateUser").hidden = $("monitorLogin").hidden = false;
  $("loginOrg").replaceChildren();
  $("loginSetup").replaceChildren();
  $("loginOtp").hidden = f.code.disabled = $("orgPicker").hidden = $("loginOrg").disabled =
    $("loginSetup").hidden = $("recoverFactor").hidden = $("backLogin").hidden = true;
  $("loginTitle").textContent = "登录管理控制台";
  $("loginHint").textContent = loginHint;
  $("loginError").textContent = "";
  $("signInAction").textContent = "登录";
  $("signInAction").disabled = false;
}
function selectLoginOrg() {
  const current = signInProof.organizations.find(o => o.org_id === $("loginOrg").value);
  const verify = current?.mfa === "verify", setup = current?.mfa === "enroll";
  const f = $("login").elements;
  f.code.value = "";
  $("loginSetup").replaceChildren();
  $("loginSetup").hidden = true;
  $("loginError").textContent = "";
  $("recoverFactor").hidden = !verify;
  $("loginOtp").hidden = f.code.disabled = !verify;
  $("loginTitle").textContent = !current ? "选择组织" : verify ? "验证登录" : setup ? "绑定验证器" : "进入组织";
  const name = current && (current.name || current.org_id);
  $("loginHint").textContent = signInProof.user + " · " + (!current ? "请选择本次进入的组织。" :
    name + (setup ? " 要求开启 MFA。请先用本人验证器完成绑定。" :
      verify ? "，请输入本人验证器的动态码。"+(current.home_org&&current.home_org!==current.org_id?"使用主组织 "+current.home_org+" 的验证器。":"") : "，确认后进入控制台。"));
  $("signInAction").textContent = setup ? "开始绑定" : verify ? "验证并登录" : "进入组织";
  if (verify) f.code.focus();
}
if ($("signInAction")) {
  $("backLogin").onclick = () => {
    if (signInProof?.organizations.length > 1 && $("orgPicker").hidden) {
      $("orgPicker").hidden = $("loginOrg").disabled = false;
      $("loginOrg").value = "";
      $("backLogin").textContent = "返回登录";
      selectLoginOrg();
      $("loginOrg").focus();
    } else {
      resetLogin(true);
      $("login").elements.password.focus();
    }
  };
  $("loginOrg").onchange = selectLoginOrg;
  $("login").onsubmit = async e => {
    e.preventDefault();
    const form = e.currentTarget, f = form.elements, btn = $("signInAction");
    if (btn.disabled || form.hidden) return;
    const gen = signInGeneration;
    $("loginError").textContent = "";
    btn.disabled = $("loginOrg").disabled = $("backLogin").disabled = $("recoverFactor").disabled = $("activateUser").disabled = true;
    try {
      if (!signInProof) {
        const user = f.user_id.value.trim();
        const request = api("/auth/login/start", {user_id:user, password:f.password.value});
        f.password.value = "";
        f.user_id.disabled = f.password.disabled = true;
        const proof = await request;
        if (gen !== signInGeneration) return;
        signInProof = {...proof, user};
        signInExpiry = setTimeout(() => {
          if (gen !== signInGeneration || !signInProof) return;
          resetLogin(true);
          $("loginError").textContent = messages.login_expired;
        }, proof.expires_in * 1000);
        $("loginCredentials").hidden = $("activateUser").hidden = $("monitorLogin").hidden = true;
        $("backLogin").hidden = false;
        $("backLogin").textContent = "返回登录";
        const many = proof.organizations.length > 1;
        $("orgPicker").hidden = !many;
        const pick = $("loginOrg");
        if (many) pick.add(new Option("请选择组织", ""));
        for (const org of proof.organizations)
          pick.add(new Option(org.name && org.name !== org.org_id ? org.name+" · "+org.org_id : org.org_id, org.org_id));
        selectLoginOrg();
        if (many) {
          pick.disabled = false;
          pick.focus();
          return;
        }
        if (proof.organizations[0].mfa !== "none") return;
      }
      const org_id = $("loginOrg").value, challenge = signInProof.challenge;
      const selected = signInProof.organizations.find(o => o.org_id === org_id);
      if (!selected) return;
      if (selected.mfa === "enroll" && $("loginSetup").hidden) {
        const enrollment = await api("/auth/login/enroll",{org_id,challenge});
        if (gen !== signInGeneration) return;
        const {canvas,manual} = factorImage(enrollment);
        $("loginSetup").replaceChildren(canvas,manual);
        $("orgPicker").hidden = true;
        if (signInProof.organizations.length > 1) $("backLogin").textContent = "重新选择组织";
        $("loginSetup").hidden = $("loginOtp").hidden = f.code.disabled = false;
        $("loginHint").textContent = (selected.name || org_id) + " · 用本人验证器扫码，输入生成的六位动态码。请勿转发二维码。";
        btn.textContent = "确认绑定并登录";
        f.code.focus();
        return;
      }
      const code = f.code.value;
      f.code.value = "";
      const result = await api("/auth/login/complete", {org_id, challenge, code});
      if (gen !== signInGeneration) return;
      csrf = result.csrf;
      await enterConsole();
    } catch (err) {
      if (gen !== signInGeneration) return;
      if (err.code === "login_expired" || !signInProof) resetLogin(true);
      $("loginError").textContent = err.message;
      if (!f.code.disabled) f.code.focus();
    } finally {
      btn.disabled = $("backLogin").disabled = $("recoverFactor").disabled = $("activateUser").disabled = false;
      $("loginOrg").disabled = $("orgPicker").hidden;
    }
  };
}
