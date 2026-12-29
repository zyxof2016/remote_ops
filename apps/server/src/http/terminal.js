// The terminal is a separate modal so a workspace pulse never replaces a live screen.
const isolatedPlan = (p) => p.gateway?.endsWith("/isolated");
let terminalAssets;
function loadTerminal() {
  if (!terminalAssets) {
    terminalAssets = Promise.all(
      ["css", "js"].map(
        (type) =>
          new Promise((resolve, reject) => {
            const asset = document.createElement(type === "css" ? "link" : "script");
            const url = "/api/v1/workbench/terminal/xterm." + type;
            asset.onload = resolve;
            asset.onerror = () => {
              asset.remove();
              reject(Error("无法加载终端组件，请检查网关配置。"));
            };
            if (type === "css") {
              asset.rel = "stylesheet";
              asset.href = url;
            } else asset.src = url;
            document.head.append(asset);
          }),
      ),
    ).catch((e) => {
      terminalAssets = null;
      throw e;
    });
  }
  return terminalAssets;
}
const terminalCall = (s, data) => api("/remote-sessions/" + s.id + "/sandbox", data);
const decodeFrame = (frame) => Uint8Array.from(atob(frame[1]), (c) => c.charCodeAt(0));
function terminalModal(s, meta, replay) {
  const dialog = node("dialog", "ttyBox"),
    screen = node("div", "ttyDisplay"),
    status = node("span", "ttyState"),
    controls = row();
  const bar = node("header"),
    more = node("div", "ttyDetails");
  bar.append(node("strong", "", replay ? "终端录像" : "隔离终端"), status);
  more.textContent =
    device(s.data.session.targets[0].device_id).asset_code +
    "　/　" +
    s.data.session.ticket +
    "　/　" +
    s.data.session.applicant;
  dialog.setAttribute("aria-label", replay ? "终端录像" : "隔离终端");
  dialog.append(bar, more, screen, controls);
  document.body.append(dialog);
  dialog.showModal();
  const term = new window.Terminal({
    cols: meta.cols,
    rows: meta.rows,
    fontSize: 14,
    scrollback: replay ? 0 : 800,
    cursorBlink: !replay,
    disableStdin: replay,
    fontFamily: "ui-monospace, 'DejaVu Sans Mono', monospace",
    theme: { background: "#102637", foreground: "#e0edf4", cursor: "#64e1cb" },
  });
  term.open(screen);
  s.consoleDialog = dialog;
  dialog.addEventListener(
    "close",
    () => {
      if (s.consoleDialog === dialog) s.consoleDialog = null;
      term.dispose();
      dialog.remove();
    },
    { once: true },
  );
  return { dialog, status, term, controls, more };
}
function sandboxLogin(s) {
  const a = s.data.session;
  const secret = field("独立网关凭据", "gatewayKey", "", null, "password");
  secret.lastChild.autocomplete = "off";
  secret.lastChild.maxLength = 64;
  const connect = button(
    "登录并开始录像",
    async () => {
      const credential = secret.lastChild.value.trim();
      secret.lastChild.value = "";
      if (!/^[a-f0-9]{64}$/.test(credential)) throw Error("请输入独立签发的 64 位网关凭据。");
      await loadTerminal();
      if (station !== s || !s.joined || !connect.isConnected) return;
      const token = hexText(crypto.getRandomValues(new Uint8Array(32)));
      const digest = hexText(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
      const res = await workAction(a, "terminal", { digest });
      if (!res.isolated || station !== s || !s.joined || !connect.isConnected) return;
      const meta = await terminalCall(s, { action: "start", credential, token });
      if (station !== s || !s.joined || !connect.isConnected) {
        await terminalCall(s, { action: "close", recording: meta.recording });
        return;
      }
      $("sheet").close();
      liveTerminal(s, meta);
      await stationSync(s);
    },
    "primary",
  );
  sheet(
    "登录隔离终端",
    [
      facts([
        ["设备", device(a.targets[0].device_id).asset_code],
        ["操作人", a.applicant],
        ["环境", "临时容器 · 无特权 · 无外部网络"],
      ]),
      node("p", "guide", "本次授权只可连接一次。屏幕输出全程录像，切勿输入敏感信息。断开后环境将被销毁。"),
      secret,
      sheetActions(
        button("取消", () => $("sheet").close()),
        connect,
      ),
    ],
    [],
    "remote",
  );
}
function liveTerminal(s, meta) {
  const { dialog, status, term, controls, more } = terminalModal(s, meta, false);
  const recording = meta.recording;
  let input = "",
    offset = 0,
    sequence = 0,
    active = true,
    busy = false,
    timer;
  more.textContent += "　/　临时容器 · 无宿主机访问权限";
  status.textContent = "正在连接";
  const leave = button("断开终端", () => dialog.close(), "primary");
  controls.append(
    node("small", "muted", "屏幕输出已纳入审计，请勿输入机密。"),
    row(endRemote(s.data.session), leave),
  );
  async function refreshAfter() {
    for (let i = 0; i < 10 && station === s; i++) {
      await new Promise((r) => setTimeout(r, 600));
      if (station !== s) return;
      await stationSync(s);
      if (issued(s, "recorded")) return;
    }
  }
  function finish() {
    clearTimeout(timer);
    if (!active) return;
    active = false;
    if (dialog.open) term.options.disableStdin = true;
    status.textContent = "已断开 · 请核对归档";
    leave.textContent = "关闭";
    refreshAfter();
  }
  dialog.addEventListener(
    "close",
    () => {
      if (active && station === s && s.joined)
        terminalCall(s, { action: "close", recording }).catch(() => {});
      finish();
    },
    { once: true },
  );
  async function poll() {
    if (!active || busy) return;
    if (station !== s || !s.joined) {
      finish();
      return;
    }
    busy = true;
    clearTimeout(timer);
    const chunk = input;
    input = "";
    try {
      const result = await terminalCall(s, { action: "step", recording, offset, sequence, input: chunk });
      if (!active || station !== s || !s.joined) return finish();
      sequence = result.next;
      for (const frame of result.frames) {
        term.write(decodeFrame(frame));
        offset++;
      }
      if (offset) status.textContent = "● 录像中";
      timer = setTimeout(poll, chunk || input || result.frames.length ? 20 : 270);
    } catch {
      finish();
    } finally {
      busy = false;
    }
  }
  term.onData((value) => {
    if (!active) return;
    if (new TextEncoder().encode(input + value).length > 1024) {
      status.textContent = "输入过长 · 请分段输入";
      return;
    }
    input += value;
    poll();
  });
  term.focus();
  poll();
}
async function screenReplay(s) {
  await loadTerminal();
  if (station !== s) return;
  const data = await workAction(s.data.session, "recording");
  if (station !== s) return;
  const { dialog, status, term, controls, more } = terminalModal(s, data.header, true);
  const frames = data.frames,
    total = Math.max(1, data.end.duration_ms);
  const slider = node("input", "ttySlider"),
    clock = node("small", ""),
    speed = node("select");
  slider.type = "range";
  slider.min = 0;
  slider.max = total;
  slider.value = 0;
  slider.setAttribute("aria-label", "录像进度");
  speed.setAttribute("aria-label", "播放速度");
  for (const x of [0.5, 1, 2, 4]) speed.add(new Option(x + "×", x));
  speed.value = "1";
  let idx = 0,
    timer,
    at = 0,
    last;
  const stamp = (ms) => Math.floor(ms / 60000) + ":" + String(Math.floor(ms / 1000) % 60).padStart(2, "0");
  more.textContent += "　/　" + time(data.header.started) + "　/　摘要已核验";
  more.title = data.sha256;
  const reasons = {
    authorization_ended: "授权失效",
    operator_closed: "主动断开",
    ended: "终端退出",
    recording_limit: "录像中断",
    disconnected: "工作台失联",
    connection_lost: "连接中断",
    unreachable: "网关不可用",
  };
  status.textContent = reasons[data.end.reason] || "已归档";
  function pause() {
    clearInterval(timer);
    timer = null;
    toggle.textContent = "播放录像";
  }
  function seek(ms) {
    if (ms < at) {
      idx = 0;
      term.reset();
    }
    at = Math.min(total, ms);
    while (idx < frames.length && frames[idx][0] <= at) term.write(decodeFrame(frames[idx++]));
    slider.value = at;
    clock.textContent = stamp(at) + " / " + stamp(total);
    if (at >= total) pause();
  }
  const toggle = button(
    "播放录像",
    () => {
      if (timer) return pause();
      if (at >= total) seek(0);
      toggle.textContent = "暂停录像";
      last = performance.now();
      timer = setInterval(() => {
        const now = performance.now();
        seek(at + (now - last) * Number(speed.value));
        last = now;
      }, 40);
    },
    "primary",
  );
  slider.oninput = () => {
    pause();
    seek(Number(slider.value));
  };
  controls.append(
    toggle,
    slider,
    clock,
    speed,
    button("关闭录像", () => dialog.close()),
  );
  dialog.addEventListener("close", pause, { once: true });
  seek(0);
}
