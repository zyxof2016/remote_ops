"use strict";
const el = id => document.getElementById(id);
const stamp = value => value ? new Date(value).toLocaleTimeString("zh-CN", {hour12:false}) : "—";
const percent = n => n.toFixed(1) + "%";
const labels = {
  online:["在线","ok"], offline:["已断开","bad"], pending:["等待上线","unknown"],
  lost:["心跳超时","bad"], fresh:["新鲜","ok"], stale:["已过期","bad"],
  healthy:["健康","ok"], unhealthy:["异常","bad"], unknown:["未知","unknown"],
  firing:["告警中","bad"], recovered:["已恢复","ok"]
};
let token = "", pending, timer, cursors=[""], nextCursor, switching=false;
const selectedId = new URLSearchParams(location.search).get("device");
let signedIn = /^[A-Za-z0-9_-]{1,64}$/.test(selectedId || "");

function status(node, key) {
  const [text, kind] = labels[key] || labels.unknown;
  node.textContent = text;
  node.dataset.kind = kind;
}

async function get(path, signal) {
  const r = await fetch("/api/v1" + path, {
    credentials:signedIn?"same-origin":"omit", redirect:"error", cache:"no-store", signal,
    headers:signedIn?{}:{Authorization:"Bearer " + token}
  });
  if (r.status === 401 || r.status === 403) throw new Error("denied");
  if (!r.ok) throw new Error("request");
  return r.json();
}

function svgElement(svg, tag, attrs, content) {
  const node = document.createElementNS(svg.namespaceURI, tag);
  for (const [k,v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (content) node.textContent = content;
  svg.append(node);
}

function chart(title, color, points, to, minutes) {
  const card = el("chart").content.firstElementChild.cloneNode(true);
  card.style.setProperty("--line", color);
  card.querySelector("h2").textContent = title;
  const svg = card.querySelector("svg");
  svg.setAttribute("aria-label", title + "，每 30 秒的平均值");
  const duration=minutes*60000;
  const left = to - duration;
  const x = t => 35 + (t - left) / duration * 398;
  const y = n => 109 - n;
  const axis = {fill:"#64798a", "font-size":11};
  for (const n of [0,50,100]) {
    svgElement(svg, "line", {x1:35,x2:433,y1:y(n),y2:y(n),stroke:"#dce5ec","stroke-dasharray":"4 4"});
    svgElement(svg, "text", {...axis,x:0,y:y(n)+4}, n+"%");
  }
  for (const n of [0,5,10,15]) {
    const t = left + n * duration/15;
    svgElement(svg, "text", {...axis,x:x(t),y:130,"text-anchor":n===0?"start":n===15?"end":"middle"}, stamp(t).slice(0,5));
  }
  let prior;
  for (const p of points) {
    const t = Date.parse(p.window_start) + p.window_s * 1000;
    if (t > to || !p.stats) { prior = null; continue; }
    const cx = x(t), cy = y(p.stats.mean);
    const full = p.quality === "complete" && !p.historical;
    if (full && prior && t-prior.t === 30000) {
      svgElement(svg, "line", {x1:prior.cx,y1:prior.cy,x2:cx,y2:cy,stroke:color,"stroke-width":2.5});
    }
    const dot = document.createElementNS(svg.namespaceURI, "circle");
    dot.setAttribute("cx",cx);
    dot.setAttribute("cy",cy);
    dot.setAttribute("r",3);
    dot.setAttribute("fill",full?color:"white");
    dot.setAttribute("stroke",p.historical?"#b36a11":color);
    dot.setAttribute("stroke-width",1.5);
    svgElement(dot, "title", {}, stamp(t) + " · " + percent(p.stats.mean) + " · " + p.count + "/6" + (p.historical?" · 补传":""));
    svg.append(dot);
    prior = full ? {cx,cy,t} : null;
  }
  const last = points.at(-1);
  card.querySelector("strong").textContent = last?.stats ? percent(last.stats.mean) : "—";
  card.querySelector(".coverage").textContent = last ? (last.historical?"历史补传":"窗口均值") + " · " + last.count + "/6 个样本" : "等待采样窗口";
  card.querySelector("p").textContent = last?.stats ?
    stamp(Date.parse(last.window_start)+30000) + " 结束 · 范围 " + percent(last.stats.min) + " – " + percent(last.stats.max) :
    "暂无可用数据";
  el("charts").append(card);
}

function bytes(value) {
  if (!Number.isFinite(value)) return "—";
  const units = ["B","KiB","MiB","GiB","TiB","PiB"];
  let i = 0;
  while (value >= 1024 && i < units.length-1) { value /= 1024; i++; }
  return value.toFixed(i?1:0) + " " + units[i];
}

function resources(items, device) {
  const getPoint = (key,dim="") => items.find(v => v.metric===key && v.dimension===dim);
  for (const [key,metric] of [["disk","disk_free_bytes"],["net","net_rx_Bps"]]) {
    const select = el(key), old = select.value;
    const dims = items.filter(v => v.metric===metric).map(v => v.dimension).sort();
    select.replaceChildren(...dims.map(d => new Option(d,d)));
    select.disabled = !dims.length;
    const preferred = key==="disk" ? "/" : dims.find(d => /^(eth|en|wl|Ethernet)/.test(d));
    select.value = [old,preferred,dims[0]].find(d => dims.includes(d)) || "";
    select.onchange = () => {
      const p = getPoint(metric,select.value);
      const end = p && Date.parse(p.window_start) + p.window_s * 1000;
      const stale = p && Date.now()-end >= p.window_s*2000;
      el(key+"-info").textContent = p ? stamp(end) + " · " + (p.historical?"历史补传":stale?"已过期":
        p.quality==="partial"?"部分采样":p.quality==="missing"?"缺样":p.window_s+" 秒窗口") : "等待采样窗口";
      if (key==="disk") {
        const pct = getPoint("disk_free_pct",select.value)?.stats?.last;
        el("space").textContent = bytes(p?.stats?.last);
        el("ratio").textContent = Number.isFinite(pct) ? percent(pct) + " 可用" : "";
        el("capacity").hidden = !Number.isFinite(pct);
        el("capacity").value = pct || 0;
      } else {
        const send = getPoint("net_tx_Bps",select.value);
        el("rx").textContent = p?.stats ? bytes(p.stats.mean)+"/s" : "—";
        el("tx").textContent = send?.stats ? bytes(send.stats.mean)+"/s" : "—";
      }
    };
    select.onchange();
  }
  const checks = el("checks");
  checks.replaceChildren();
  for (const s of device.services || []) {
    const tag = document.createElement("span");
    status(tag,s.health);
    tag.textContent = s.target + " · " + tag.textContent + " · " + stamp(s.checked_at);
    checks.append(tag);
  }
  const avail = getPoint("memory_available_bytes");
  if (avail?.stats) {
    const tag = document.createElement("span");
    tag.textContent = (avail.historical?"补传 · ":"") + "可用内存 " + bytes(avail.stats.last) + " · " + stamp(Date.parse(avail.window_start)+30000);
    checks.append(tag);
  }
  if (device.outbox) {
    const tag = document.createElement("span");
    tag.textContent = "上次心跳待确认 · " + device.outbox.events + " 条事件 / " + device.outbox.windows + " 个窗口";
    checks.append(tag);
  }
  if (device.degraded) {
    const tag = document.createElement("span");
    tag.textContent=device.outbox ? "累计丢弃 " + device.outbox.dropped + " 条" : "采集降级";
    tag.dataset.kind="bad";
    checks.append(tag);
  }
}

function records(id, items) {
  const list = el(id);
  list.replaceChildren();
  if (!items.length) {
    const message = document.createElement("p");
    message.textContent = id === "alerts" ? "暂无告警记录" : "这段时间内没有事件";
    list.append(message);
  }
  for (const item of items) {
    const row = document.createElement("div");
    const time = document.createElement("time"), name = document.createElement("span"), badge = document.createElement("b");
    time.dateTime = item.at || item.fired_at;
    time.textContent = stamp(time.dateTime);
    time.title = new Date(time.dateTime).toLocaleString();
    if (item.rule_id) {
      name.textContent = item.rule_id === "cpu_high" ? "CPU 持续过高" : item.rule_id === "service_down" ? item.dimension + " 服务异常" : item.rule_id;
      status(badge,item.state);
      if (item.notification) {
        const n = item.notification, note = document.createElement("small");
        const state = {queued:"待提交",submitted:"已提交",failed:"失败",cancelled:"已取消",unknown:"结果未知",delivered:"已送达"};
        note.textContent = "通知" + state[n.status] + " · " + n.attempts + " 次";
        name.append(document.createElement("br"),note);
      }
    } else if (item.kind === "service_changed") {
      const [service, health] = item.summary.split(" ");
      name.textContent = service + (item.historical?" · 补传":"");
      status(badge,health);
    } else {
      name.textContent = item.summary;
      badge.textContent = "数据缺口";
    }
    row.append(time,name,badge);
    list.append(row);
  }
}

async function load() {
  clearTimeout(timer);
  pending?.abort();
  pending = new AbortController();
  const {signal} = pending;
  const current=pending;
  const timeout = setTimeout(() => current.abort("timeout"), 9000);
  const minutes=Number(el("span").value);
  const cursor=cursors.at(-1);
  el("prev").disabled=el("next").disabled=true;
  el("refresh").disabled = true;
  try {
    const [me, devices] = await Promise.all([get("/me",signal),get("/devices?limit=200"+(cursor?"&cursor="+encodeURIComponent(cursor):""),signal)]);
    const wanted = !switching && (el("devices").value || (signedIn && selectedId));
    if (wanted && signedIn && !devices.items.some(d=>d.device_id===wanted)) devices.items.unshift(await get("/devices/"+encodeURIComponent(wanted),signal));
    const selected = devices.items.find(d => d.device_id === wanted) || devices.items[0];
    const to = Date.now();
    let cpu, memory, latest, events, alerts;
    if (selected) {
      const path = "/devices/" + encodeURIComponent(selected.device_id);
      const range = "?from=" + new Date(to-minutes*60000).toISOString() + "&to=" + new Date(to).toISOString();
      [cpu,memory,latest,events,alerts] = await Promise.all([
        get(path + "/metrics" + range + "&limit=200&metric=cpu_pct",signal),
        get(path + "/metrics" + range + "&limit=200&metric=memory_pct",signal),
        get(path + "/metrics" + range + "&limit=200&latest=true",signal),
        get(path + "/events" + range + "&limit=200",signal),
        get("/alerts?limit=5&device_id=" + encodeURIComponent(selected.device_id),signal)
      ]);
    }
    if (signal.aborted) return;
    el("login").hidden = true;
    el("panel").hidden = el("leave").hidden = false;
    el("identity").textContent = me.org_id + " · 只读";
    el("devices").replaceChildren(...devices.items.map(d => new Option(d.asset_code + " · " + d.name, d.device_id)));
    el("warning").textContent="";
    switching=false;
    nextCursor=devices.next_cursor;
    el("paging").hidden=!nextCursor && !cursor;
    el("pageNum").textContent="第 "+cursors.length+" 页";
    el("prev").disabled=!cursor;
    el("next").disabled=!nextCursor;
    el("details").hidden = !selected;
    el("title").textContent = selected?.name || "暂无设备";
    el("meta").textContent = "";
    el("updated").textContent = "最近更新 " + stamp(to);
    if (!selected) return;
    el("devices").value = selected.device_id;
    if(signedIn && location.search!=="?device="+selected.device_id)
      history.replaceState(null,"","/?device="+encodeURIComponent(selected.device_id)+location.hash);
    el("tip").textContent=selected.state!=="enabled"?"设备尚未启用或已停用、隔离。图表仅供回溯。":
      selected.link!=="online"?"当前连接未确认，请核对最后心跳和接入服务。图表显示历史数据。":
      selected.freshness!=="fresh"?"尚未收到新鲜数据，首次上线需等待完整采样窗口。":
      selected.health==="unhealthy"?"请检查下方异常服务及告警记录，恢复后核对业务状态。":
      selected.health==="unknown"?"业务健康尚未确认。请检查是否已配置服务探针及其最近结果。":"";
    el("meta").textContent = [selected.asset_code,selected.target,"Agent " + (selected.agent_version || "—"),selected.group_id].join("   /   ");
    for (const key of ["link","freshness","health"]) status(el(key),selected[key]);
    el("heartbeat").textContent = selected.heartbeat_at ? new Date(selected.heartbeat_at).toLocaleString("zh-CN",{hour12:false}) : "—";
    el("heartbeat").title = selected.heartbeat_at ? new Date(selected.heartbeat_at).toLocaleString() : "";
    el("charts").replaceChildren();
    chart("CPU 使用率", "#147d76", cpu.items,to,minutes);
    chart("内存使用率", "#4668cf", memory.items,to,minutes);
    for(const label of document.querySelectorAll(".period"))label.textContent=el("span").selectedOptions[0].text;
    resources(latest.items,selected);
    records("events",events.items.slice(-5).reverse());
    records("alerts",alerts.items);
    if (events.next_cursor || latest.next_cursor || cpu.next_cursor || memory.next_cursor) el("warning").textContent = "当前时间段数据超过分页上限，仅显示首批记录";
  } catch (e) {
    if (signal.aborted && signal.reason !== "timeout") return;
    if (e.message==="denied" && signedIn) {
      signedIn=false;
      logout();
      el("login").hidden=true;
      el("leave").hidden=false;
      el("leave").onclick=()=>location.assign("/console");
      el("warning").textContent="登录已过期或无权查看此设备，请返回控制台重新核对权限。";
    } else if (e.message === "denied" || (el("panel").hidden && !signedIn)) {
      logout();
      el("warning").textContent = e.message === "denied" ? "请检查只读令牌和查看权限。" : "连接失败，请稍后重试。";
    } else {
      if (signedIn) el("leave").hidden=false;
      el("warning").textContent = "刷新失败，监控数据暂不可用。10 秒后重试。";
      if(cursor){ cursors=[""]; switching=true; }
      el("paging").hidden=true;
      el("details").hidden = true;
    }
  } finally {
    clearTimeout(timeout);
    if (pending?.signal === signal) {
      el("refresh").disabled = false;
      if (token || signedIn) timer = setTimeout(load,10000);
    }
  }
}
function logout() {
  clearTimeout(timer);
  pending?.abort();
  token = "";
  cursors=[""]; nextCursor=null; switching=false;
  el("token").value = "";
  el("login").hidden = false;
  el("panel").hidden = el("leave").hidden = true;
  el("identity").textContent = "只读监控";
  el("warning").textContent = "";
  el("devices").replaceChildren();
  for (const k of ["title","meta","tip","charts","events","alerts","updated","heartbeat","link","freshness","health",
                   "checks","disk","net","space","ratio","disk-info","net-info","rx","tx"]) el(k).replaceChildren();
  el("net").onchange = el("disk").onchange = null;
  el("capacity").value = 0;
  el("heartbeat").removeAttribute("title");
}
el("login").onsubmit = e => {
  e.preventDefault();
  signedIn=false;
  token = el("token").value.trim();
  el("token").value = "";
  load();
};
el("refresh").onclick = el("span").onchange = load;
el("next").onclick=()=>{ if(nextCursor){ cursors.push(nextCursor); switching=true; el("details").hidden=true; load(); } };
el("prev").onclick=()=>{ if(cursors.length>1){ cursors.pop(); switching=true; el("details").hidden=true; load(); } };
el("devices").onchange = () => { el("details").hidden = true; load(); };
el("leave").onclick = () => { if (signedIn) location.assign("/console" + (/^#[a-z]+(?:\/configs)?$/.test(location.hash) ? location.hash : "")); else logout(); };
if (signedIn) {
  el("leave").textContent="返回控制台";
  el("login").hidden=true;
  window.addEventListener("pageshow",()=>{if(signedIn)load()});
}
window.addEventListener("pagehide",logout);
