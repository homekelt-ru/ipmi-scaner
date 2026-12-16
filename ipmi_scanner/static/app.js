const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtShort = t => t ? new Date(t * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—";
const fmt = t => t ? new Date(t * 1000).toLocaleString("ru-RU") : "—";
let collecting = [], defaultCreds = false, dlgIp = null;
let uidState, ctlBusy = false;
let hosts = [], sortKey = "ip", sortDir = 1, wasRunning = false;
let switches = [], swPolling = [], swDefaults = {}, swArmed = null, swProtoInit = false;

const ipNum = ip => ip.split(".").reduce((a, b) => a * 256 + +b, 0);

async function api(path, body) {
  const opt = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.message) data.message = data.error || ("HTTP " + r.status);
  return data;
}

const shortCpu = m => String(m || "").replace(/\((R|TM)\)/g, "").replace(/\s+CPU\b/, "").replace(/\s+/g, " ").trim();
const fmtGiB = g => g >= 1024 ? (g / 1024).toFixed(g % 1024 ? 1 : 0) + " ТиБ" : Math.round(g * 10) / 10 + " ГиБ";
const vendorOf = h => h.info?.system?.manufacturer || h.vendor;
const modelOf = h => h.info?.system?.model || h.product;
function hwLines(h) {
  const s = h.info?.system || {}, out = [];
  if (s.cpu_model) out.push((s.cpu_count ? s.cpu_count + " × " : "") + shortCpu(s.cpu_model));
  if (s.memory_gib) out.push("ОЗУ " + fmtGiB(s.memory_gib));
  if (h.info?.power_watts != null) out.push(`${h.info.power_watts} Вт · ${fmtShort(h.info_at)}`);
  return out.map(x => `<div class="sub" title="${esc(x)}">${esc(x)}</div>`).join("");
}

const ago = t => {
  if (!t) return "—";
  const d = Math.max(0, Date.now() / 1000 - t);
  if (d < 90) return "только что";
  if (d < 3600) return Math.round(d / 60) + " мин назад";
  if (d < 86400) return Math.round(d / 3600) + " ч назад";
  return Math.round(d / 86400) + " дн назад";
};
function authTitle(i) {
  if (!i || i.completion_code) return "";
  const m = [];
  if (i.auth_none) m.push("NONE"); if (i.auth_md2) m.push("MD2"); if (i.auth_md5) m.push("MD5");
  if (i.auth_password) m.push("PASSWORD"); if (i.auth_oem) m.push("OEM");
  return "Методы аутентификации IPMI 1.5: " + (m.join(", ") || "RMCP+ (только 2.0)");
}
let vendorFilter = null;
const searchText = h => [h.ip, h.mac, h.host_ip, h.host_hostname, h.name, h.rack, h.note, vendorOf(h), modelOf(h), h.info?.system?.serial, h.info?.system?.hostname, ...(h.addresses || []).map(a => a.mac), ...(h.links || []).map(l => l.switch_name + " " + l.port_name)].join(" ").toLowerCase();

function renderRackOptions() {
  const racks = [...new Set(hosts.map(h => (h.rack || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b, "ru"));
  const sel = $("#rackFilter"), cur = sel.value;
  sel.innerHTML = '<option value="">Все стойки</option>' +
    racks.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join("") +
    '<option value="__none__">Без стойки</option>';
  sel.value = [...sel.options].some(o => o.value === cur) ? cur : "";
  $("#rackList").innerHTML = racks.map(r => `<option value="${esc(r)}"></option>`).join("");
  return sel.value;
}

function render() {
  const q = $("#q").value.trim().toLowerCase(), only = $("#onlyOnline").checked;
  const rackSel = renderRackOptions();
  const rackOf = h => (h.rack || "").trim();
  const shown = hosts.filter(h => (!only || h.online) && (!vendorFilter || (vendorOf(h) || "неизвестно") === vendorFilter) &&
    (!rackSel || (rackSel === "__none__" ? !rackOf(h) : rackOf(h) === rackSel)) &&
    (!q || searchText(h).includes(q)));
  const cmp = (a, b) => {
    let x = a[sortKey], y = b[sortKey];
    if (sortKey === "ip") { x = ipNum(x); y = ipNum(y); }
    return (x ?? "") > (y ?? "") ? sortDir : (x ?? "") < (y ?? "") ? -sortDir : 0;
  };
  const sorted = [...shown].sort(cmp);
  const group = $("#groupRacks").checked;
  if (group) sorted.sort((a, b) => (rackOf(a) || "\uffff").localeCompare(rackOf(b) || "\uffff", "ru") || cmp(a, b));
  $("#count").textContent = hosts.length ? `Показано ${shown.length} из ${hosts.length}` : "";
  const rowHtml = h => {
    const i = h.data.ipmi, rf = h.data.redfish;
    const ver = i && !i.completion_code ? [i.ipmi_v15 && "1.5", i.ipmi_v2 && "2.0"].filter(Boolean).join(" / ") : (i ? "?" : "ASF");
    const vendor = vendorOf(h), model = modelOf(h);
    const power = h.info?.system?.power_state;
    const busy = collecting.includes(h.ip), has = h.has_creds || defaultCreds;
    return `<tr class="${h.online ? "" : "offline"}">
      <td class="ipcell"><span class="dot" title="${h.online ? "в сети" : "не ответил в последнем скане"}"></span><a class="mono" href="https://${esc(h.ip)}/" target="_blank" rel="noopener">${esc(h.ip)}</a><div class="mono sub">${esc(h.mac || "")}</div>${h.host_ip ? `<div class="mono sub" title="host IPv4">host: ${esc(h.host_ip)}${h.host_hostname ? " · " + esc(h.host_hostname) : ""}</div>` : ""}${(h.links || []).filter(l => l.addr_role === "host").slice(0, 2).map(l => `<div class="sub" title="${esc(l.addr_mac)}${l.vlan ? " · VLAN " + l.vlan : ""}">⇄ ${esc(l.switch_name || l.switch_ip)} / ${esc(l.port_name)}${l.vlan ? " · VLAN " + l.vlan : ""}${l.is_uplink ? " (магистраль)" : ""}</div>`).join("")}</td>
      <td class="srv"><input class="note nm" data-f="name" data-ip="${esc(h.ip)}" value="${esc(h.name)}" maxlength="100" placeholder="название"><input class="note" data-f="note" data-ip="${esc(h.ip)}" value="${esc(h.note)}" maxlength="500" placeholder="комментарий"></td>
      <td class="rackcell"><input class="note rack" data-f="rack" data-ip="${esc(h.ip)}" value="${esc(h.rack || "")}" maxlength="60" placeholder="—" list="rackList" autocomplete="off"></td>
      <td class="wrapc hw">${vendor || model ? `<div><b>${esc(vendor || "")}</b>${model && model !== vendor ? " " + esc(model.startsWith(vendor || "\0") ? model.slice(vendor.length).trim() : model) : ""}</div>` : '<span class="muted">—</span>'}${hwLines(h)}</td>
      <td title="${esc(authTitle(i))}"><div class="tags"><span class="pill info">IPMI ${esc(ver)}</span>${rf ? `<span class="pill" title="Redfish ${esc(rf.version || "")}">Redfish</span>` : ""}${i && i.auth_none ? '<span class="pill bad" title="BMC допускает вход без пароля">без пароля</span>' : ""}</div></td>
      <td><div class="bmccell"><div class="line"><button class="ghost sm bmcbtn" data-ip="${esc(h.ip)}">${busy ? "…" : h.info ? "Управление" : has ? "Собрать" : "Войти"}</button>${power ? `<span class="pill ${power === "On" ? "ok" : power === "Off" ? "off" : "warn"}">${esc(power)}</span>` : ""}</div>${h.info_error ? `<div class="err" title="${esc(h.info_error)}">⚠ ${esc(h.info_error)}</div>` : ""}</div></td>
      <td title="Впервые: ${esc(fmt(h.first_seen))}&#10;Последний ответ: ${esc(fmt(h.last_seen))}">${esc(ago(h.last_seen))}</td>
      <td><button class="del" data-ip="${esc(h.ip)}" title="Удалить из списка">✕</button></td>
    </tr>`;
  };
  let rowsHtml;
  if (!sorted.length) rowsHtml = `<tr><td colspan="8" class="muted">${hosts.length ? "Ничего не найдено по фильтру." : "Пока ничего не найдено. Запустите скан."}</td></tr>`;
  else if (group) {
    rowsHtml = "";
    let curRack = null;
    for (const h of sorted) {
      const rk = rackOf(h);
      if (rk !== curRack) {
        curRack = rk;
        const n = sorted.filter(x => rackOf(x) === rk).length;
        rowsHtml += `<tr class="rack-head"><td colspan="8"><b>${esc(rk || "Без стойки")}</b> <span class="muted">· серверов: ${n}</span></td></tr>`;
      }
      rowsHtml += rowHtml(h);
    }
  } else rowsHtml = sorted.map(rowHtml).join("");
  $("#rows").innerHTML = rowsHtml;

  const online = hosts.filter(h => h.online).length;
  const vendors = {};
  hosts.forEach(h => { const v = vendorOf(h) || "неизвестно"; vendors[v] = (vendors[v] || 0) + 1; });
  const kpi = (n, l) => `<div class="kpi"><b>${n}</b><span class="l">${l}</span></div>`;
  $("#stats").innerHTML = kpi(hosts.length, "всего BMC") + kpi(online, "в сети") +
    kpi(hosts.filter(h => h.info).length, "с данными") + kpi(hosts.filter(h => h.data.redfish).length, "с Redfish") +
    `<div class="kpi vend"><span class="l">Производители</span><div class="chips">${Object.entries(vendors).sort((a, b) => b[1] - a[1]).map(([k, v]) =>
      `<button class="vchip ${vendorFilter === k ? "on" : ""}" data-v="${esc(k)}" title="Показать только ${esc(k)}">${esc(k)} · ${v}</button>`).join("")}</div></div>`;
}
$("#stats").addEventListener("click", e => { const b = e.target.closest(".vchip"); if (b) { vendorFilter = vendorFilter === b.dataset.v ? null : b.dataset.v; render(); } });
$("#q").addEventListener("input", render);
$("#onlyOnline").addEventListener("change", render);
$("#rackFilter").addEventListener("change", render);
$("#groupRacks").addEventListener("change", render);

async function refresh() {
  const [st, h, sc, sw] = await Promise.all([api("/api/status"), api("/api/hosts"), api("/api/scans"), api("/api/switches")]);
  hosts = Array.isArray(h) ? h : [];
  collecting = st.collecting || []; defaultCreds = !!st.default_creds;
  swPolling = st.polling_switches || [];
  switches = (sw && sw.switches) || []; swDefaults = (sw && sw.defaults) || {};
  const ed = document.activeElement;
  if (!(ed && ed.classList && (ed.classList.contains("note") || ed.id === "q"))) render();  // не затирать поле, которое сейчас редактируют
  renderSwitches();
  renderDlg();
  const r = st.running;
  $("#scanBtn").disabled = !!r;
  $("#status").textContent = r
    ? `Идёт скан ${r.count} адресов (${Math.round(st.now - r.started)} с)…`
    : (st.next_run ? `Следующий плановый скан: ${fmt(st.next_run)}` : "Скан только вручную");
  $("#status").className = "pill" + (r ? " busy" : "");
  if (st.networks && st.networks.length) $("#targets").placeholder = "Пусто — сети из конфига: " + st.networks.join(" ");
  if (wasRunning && !r) $("#msg").textContent = "Скан завершён.";
  wasRunning = !!r;
  $("#scans").innerHTML = (Array.isArray(sc) ? sc : []).map(s => `<tr>
    <td>${esc(fmt(s.started))}</td>
    <td>${s.finished ? (s.finished - s.started).toFixed(1) + " с" : "…"}</td>
    <td class="mono wrapc">${esc(s.targets.join(" "))}</td>
    <td>${s.found ?? "—"}</td><td>${s.new ?? "—"}</td>
    <td class="bad">${esc(s.error || "")}</td></tr>`).join("");
}

function syncCtlUI(h) {
  const st = h?.info?.system?.power_state;
  const p = $("#pwrState");
  if (p) {
    p.textContent = "Питание: " + (st === "On" ? "включён" : st === "Off" ? "выключен" : "неизвестно");
    p.className = "pill " + (st === "On" ? "ok" : st === "Off" ? "off" : "warn");
  }
  const u = $("#uidState");
  if (u) {
    u.textContent = "UID: " + (uidState === true ? "включён" : uidState === false ? "выключен" : uidState === undefined ? "…" : "нет данных");
    u.className = "pill " + (uidState === true ? "ok" : "off");
  }
  const can = !!(h && (h.has_creds || defaultCreds)) && !ctlBusy;
  const set = (id, dis) => { const el = $(id); if (el) el.disabled = dis; };
  set("#pwrOn", !can || st === "On");
  set("#pwrReset", !can || st === "Off");
  set("#pwrOff", !can || st === "Off");
  set("#pwrHardOff", !can || st === "Off");
  set("#uidOn", !can || uidState === true);
  set("#uidOff", !can || uidState === false);
}
async function loadUid(ip) {
  const h = hosts.find(x => x.ip === ip) || {};
  uidState = undefined; syncCtlUI(h);
  if (!(h.has_creds || defaultCreds)) { uidState = null; syncCtlUI(h); return; }
  const r = await api("/api/uid", { ip, action: "status" });
  if (dlgIp !== ip) return;
  uidState = r.ok ? (r.uid === true ? true : r.uid === false ? false : null) : null;
  if (!r.ok) $("#ctlMsg").innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`;
  syncCtlUI(h);
}
async function powerCall(action) {
  const ip = dlgIp;
  const h = hosts.find(x => x.ip === ip) || {};
  const label = h.name ? h.name + " (" + ip + ")" : ip;
  const ask = {
    reset: `Перезагрузить сервер ${label}? Будет отправлен аппаратный сброс (Reset).`,
    off: `Выключить сервер ${label}? Будет отправлена команда мягкого выключения (ACPI).`,
    hard_off: `Снять питание с сервера ${label}? Несохранённые данные могут быть потеряны.`
  }[action];
  if (ask && !window.confirm(ask)) return;
  if (!(await saveCreds())) return;
  if (dlgIp !== ip) return;
  ctlBusy = true; syncCtlUI(h);
  $("#ctlMsg").innerHTML = '<span class="spin"></span>Отправляю команду…';
  let r;
  try { r = await api("/api/power", { ip, action }); } catch (e) { r = { ok: false, message: "Нет ответа от сервиса: " + e }; }
  ctlBusy = false;
  if (dlgIp !== ip) return;
  if (!r.ok) {
    $("#ctlMsg").innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`;
    syncCtlUI(hosts.find(x => x.ip === ip) || {});
    return;
  }
  if (r.power_state) {
    const hh = hosts.find(x => x.ip === ip);
    if (hh && hh.info) { hh.info.system = hh.info.system || {}; hh.info.system.power_state = r.power_state; }
  }
  $("#ctlMsg").textContent = r.message || "Команда отправлена";
  syncCtlUI(hosts.find(x => x.ip === ip) || {});
  refresh();
  setTimeout(() => { if (dlgIp === ip) api("/api/collect", { ip }).then(refresh); }, 2500);
}
async function uidCall(action) {
  const ip = dlgIp;
  if (!(await saveCreds())) return;
  if (dlgIp !== ip) return;
  ctlBusy = true; syncCtlUI(hosts.find(x => x.ip === ip) || {});
  $("#ctlMsg").innerHTML = '<span class="spin"></span>Переключаю UID…';
  let r;
  try { r = await api("/api/uid", { ip, action }); } catch (e) { r = { ok: false, message: "Нет ответа от сервиса: " + e }; }
  ctlBusy = false;
  if (dlgIp !== ip) return;
  if (!r.ok) {
    $("#ctlMsg").innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`;
  } else {
    uidState = r.uid === true ? true : r.uid === false ? false : null;
    $("#ctlMsg").textContent = r.message || "";
  }
  syncCtlUI(hosts.find(x => x.ip === ip) || {});
}

function renderDlg() {
  if (!dlgIp) return;
  const h = hosts.find(x => x.ip === dlgIp); if (!h) return;
  const canVm = h.has_creds || defaultCreds;
  document.querySelectorAll('.tabs button:not([data-tab="tabInfo"])').forEach(b => b.disabled = !canVm);
  if (!canVm && curTab !== "tabInfo") showTab("tabInfo");
  syncCtlUI(h);
  let html = "";
  if (h.info_error) html += `<div class="bad" style="margin-bottom:8px">${esc(h.info_error)}</div>`;
  if (collecting.includes(dlgIp)) html += '<div class="muted">Собираю данные…</div>';
  const i = h.info;
  if (i) {
    const s = i.system || {}, b = i.bmc || {};
    const rows = [["Производитель", s.manufacturer], ["Модель", s.model], ["Серийный номер", s.serial], ["Партномер", s.part_number],
      ["Имя хоста", s.hostname], ["Питание", s.power_state], ["Состояние", s.health], ["Прошивка BMC", b.firmware], ["BIOS", s.bios_version],
      ["Процессоры", s.cpu_model ? (s.cpu_count ? s.cpu_count + " × " : "") + shortCpu(s.cpu_model) : null],
      ["Ядра / потоки", s.cpu_cores ? s.cpu_cores + (s.cpu_threads ? " / " + s.cpu_threads : "") : null], ["Память", s.memory_gib ? fmtGiB(s.memory_gib) : null],
      ["Потребление", i.power_watts != null ? `${i.power_watts} Вт${i.power_source ? " · " + i.power_source : ""}` : "Нет данных (BMC не измеряет)"]]
      .filter(r => r[1] != null && r[1] !== "");
    html += '<table class="kv">' + rows.map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td></tr>`).join("") + "</table>";
    if (i.sensors && i.sensors.length) html += '<div class="muted" style="margin-bottom:4px">Датчики</div><div class="sensors">' +
      i.sensors.map(x => `<span class="chip ${x.status && !["ok", "OK"].includes(x.status) ? "warn" : ""}">${esc(x.name)}: ${esc(x.value)} ${esc(x.unit)}</span>`).join("") + "</div>";
    html += `<div class="muted" style="margin-top:8px;font-size:12px">Источник: ${esc(i.source)}, ${esc(fmt(h.info_at))}</div>`;
  }
  $("#dlgInfo").innerHTML = html;
  renderHostNetInfo(h);
}
function fillHostNet(h) {
  $("#hnAddr").value = h.host_ip || "";
  $("#hnMask").value = h.host_mask || "";
  $("#hnGw").value = h.host_gw || "";
  $("#hnDns").value = h.host_dns || "";
  $("#hnHost").value = h.host_hostname || h.name || "";
}
function renderHostNetInfo(h) {
  const addrs = h.addresses || [], links = h.links || [];
  const parts = [];
  const hostMacs = addrs.filter(a => a.role === "host" && a.mac);
  const srcLabel = s => s === "ipmi" ? "System LAN / IPMI" : s === "redfish" ? "Redfish" : s;
  if (hostMacs.length) parts.push("MAC хоста: " + hostMacs.map(a => `<span class="mono">${esc(a.mac)}</span> <span class="muted">(${esc(srcLabel(a.source))})</span>`).join(", "));
  else if (h.host_ip || h.has_creds || defaultCreds) parts.push('<span class="warn">MAC хоста ещё не определён — нажмите «Определить MAC».</span>');
  const bmcMac = addrs.filter(a => a.role === "bmc" && a.mac);
  if (bmcMac.length) parts.push("MAC BMC: " + bmcMac.map(a => `<span class="mono">${esc(a.mac)}</span>`).join(", "));
  if (links.length) parts.push("Порты коммутаторов: " + links.slice(0, 6).map(l =>
    `${esc(l.switch_name || l.switch_ip)} / ${esc(l.port_name)}${l.vlan ? " (VLAN " + l.vlan + ")" : ""} — ${l.addr_role === "host" ? "хост" : "BMC"}${l.is_uplink ? " <span class=\"warn\">магистраль</span>" : ""}`).join("; "));
  $("#hnStatus").innerHTML = parts.join("<br>");
}
let curTab = "tabInfo";
function showTab(id) {
  curTab = id;
  document.querySelectorAll(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === id));
  document.querySelectorAll(".tabpane").forEach(p => p.hidden = p.id !== id);
}
document.querySelector(".tabs").addEventListener("click", e => { const b = e.target.closest("button[data-tab]"); if (b && !b.disabled) showTab(b.dataset.tab); });
const AI_KEYS = { address: "#aiAddr", netmask: "#aiMask", gateway: "#aiGw", dns: "#aiDns", hostname: "#aiHost", disk: "#aiDisk", iface: "#aiIface", timezone: "#aiTz" };
function aiRestore() {  // сеть из карточки сервера, иначе последние введённые параметры для этого BMC
  const h = hosts.find(x => x.ip === dlgIp) || {};
  let saved = {}; try { saved = JSON.parse(localStorage.getItem("ai:" + dlgIp) || "{}"); } catch { }
  const fromHost = { address: h.host_ip, netmask: h.host_mask, gateway: h.host_gw, dns: h.host_dns, hostname: h.host_hostname };
  for (const [k, sel] of Object.entries(AI_KEYS)) {
    const field = $(sel);
    field.value = fromHost[k] || saved[k] || field.defaultValue;
  }
}
function aiSave() { try { localStorage.setItem("ai:" + dlgIp, JSON.stringify(Object.fromEntries(Object.entries(AI_KEYS).map(([k, sel]) => [k, $(sel).value.trim()])))); } catch { } }
function showTunnel(r) {
  const m = $("#tunMsg");
  $("#tunClose").hidden = !(r && r.open);
  if (!r || !r.ok) { m.innerHTML = r ? `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>` : ""; return; }
  m.innerHTML = r.open ? `Туннель открыт: <a href="${esc(r.url)}" target="_blank" rel="noopener" class="mono">${esc(r.url)}</a><br>
    <span class="muted">Браузер один раз покажет предупреждение о сертификате BMC — это нормально. Туннель закроется после ${esc(r.idle_minutes)} мин простоя; работает только с вашего IP.</span>` : "";
}
$("#tunOpen").onclick = async () => {
  $("#tunMsg").textContent = "Открываю…";
  const r = await api("/api/tunnel", { ip: dlgIp, action: "open" });
  showTunnel(r);
  if (r.ok && r.url) window.open(r.url, "_blank", "noopener");
};
$("#tunClose").onclick = async () => { const r = await api("/api/tunnel", { ip: dlgIp, action: "close" }); showTunnel(null); $("#tunMsg").textContent = r.message || ""; };
function openDlg(ip) {
  const h = hosts.find(x => x.ip === ip); if (!h) return;
  dlgIp = ip;
  $("#dlgTitle").textContent = "BMC " + ip + (h.name ? " — " + h.name : "");
  $("#dlgUser").value = h.bmc_user || "";
  $("#dlgPass").value = "";
  $("#dlgPass").placeholder = h.has_creds ? "сохранён — оставьте пустым" : (defaultCreds ? "пусто — стандартный" : "пароль");
  $("#dlgMsg").textContent = "";
  $("#ctlMsg").textContent = ""; uidState = undefined; ctlBusy = false;
  $("#dlgRack").value = h.rack || ""; $("#rackStatus").textContent = "";
  $("#vmStatus").textContent = ""; $("#isoUrl").value = ""; $("#isoBoot").checked = false;
  $("#aiMsg").innerHTML = ""; $("#aiPass").value = ""; $("#aiConfirm").checked = false; aiRestore();
  fillHostNet(h); $("#hnStatus").innerHTML = "";
  showTunnel(null); api("/api/tunnel", { ip, action: "status" }).then(r => { if (dlgIp === ip && r.open) showTunnel(r); });
  showTab("tabInfo"); loadIso(); renderDlg(); $("#dlg").showModal();
  loadUid(ip);
}
async function saveCreds() {
  const user = $("#dlgUser").value.trim();
  if (!user) return true;
  const r = await api("/api/creds", { ip: dlgIp, username: user, password: $("#dlgPass").value });
  if (!r.ok) { $("#dlgMsg").textContent = r.message || "Ошибка"; return false; }
  $("#dlgPass").value = "";
  return true;
}
let dlgFiles = [], isoLib = { enabled: false, files: [] };
async function loadIso() {
  const r = await api("/api/iso?ip=" + encodeURIComponent(dlgIp || ""));
  dlgFiles = r.files || [];
  aiPick();
  $("#isoFile").innerHTML = '<option value="">' + (r.enabled ? "— образ из библиотеки —" : "библиотека выключена (IPMI_ISO_DIR)") + "</option>" +
    dlgFiles.map(f => `<option value="${esc(f.name)}">${esc(f.name)} (${(f.size / 1048576).toFixed(0)} МБ)</option>`).join("");
}
const aiPick = () => {
  const cur = $("#aiImage").value;
  $("#aiImage").innerHTML = '<option value="">— boot.iso AlmaLinux 10 из библиотеки —</option>' +
    dlgFiles.map(f => `<option value="${esc(f.name)}">${esc(f.name)} (${(f.size / 1048576).toFixed(0)} МБ)</option>`).join("");
  const guess = dlgFiles.find(f => /boot/i.test(f.name));
  $("#aiImage").value = cur || (guess ? guess.name : "");
};
$("#aiGo").onclick = async () => {
  const msg = $("#aiMsg"), v = id => $(id).value.trim();
  const fail = t => { msg.innerHTML = `<div class="result err">${esc(t)}</div>`; };
  if (!$("#aiImage").value) return fail("Выберите boot.iso (загрузите его в библиотеку образов на главной странице).");
  if (!$("#aiConfirm").checked) return fail("Подтвердите, что диск сервера будет стёрт.");
  if (!(await saveCreds())) return;
  msg.innerHTML = '<div class="result"><span class="spin"></span>Собираю образ и подключаю к BMC — это может занять несколько минут, не закрывайте окно…</div>';
  $("#aiGo").disabled = true;
  try {
    const r = await api("/api/autoinstall", { ip: dlgIp, image: $("#aiImage").value, confirm: true,
      address: v("#aiAddr"), netmask: v("#aiMask"), gateway: v("#aiGw"), dns: v("#aiDns"), hostname: v("#aiHost"),
      password: $("#aiPass").value, disk: v("#aiDisk"), iface: v("#aiIface"), timezone: v("#aiTz") });
    if (!r.ok) return fail(r.message || r.error || "Ошибка");
    aiSave(); $("#aiPass").value = ""; $("#aiConfirm").checked = false; showMedia(r);
    const lh = hosts.find(x => x.ip === dlgIp);
    if (lh) { lh.host_ip = v("#aiAddr"); lh.host_mask = v("#aiMask"); lh.host_gw = v("#aiGw"); lh.host_dns = v("#aiDns"); lh.host_hostname = v("#aiHost"); fillHostNet(lh); }
    refresh();
    msg.innerHTML = `<div class="result ok"><b>${esc(r.message)}</b><ol>
      <li>Проверьте подключение ISO и разовую загрузку с CD в BMC, затем перезагрузите сервер.</li>
      <li>Дождитесь окончания установки, сервер перезагрузится сам. На Gen8 загрузка с виртуального CD идёт долго (до 15 минут).</li>
      <li>Затем нажмите «Отключить» на вкладке «Виртуальный CD» и войдите: <span class="mono">ssh root@${esc(v("#aiAddr"))}</span></li></ol></div>`;
  } catch (e) { fail("Нет ответа от сервиса (сборка могла быть прервана): " + e); }
  finally { $("#aiGo").disabled = false; }
};
$("#isoFile").onchange = () => { const f = dlgFiles.find(x => x.name === $("#isoFile").value); $("#isoUrl").value = f ? f.url : ""; };

const mb = n => n >= 1073741824 ? (n / 1073741824).toFixed(2) + " ГБ" : (n / 1048576).toFixed(1) + " МБ";
async function refreshIsoLib() {
  isoLib = await api("/api/iso");
  $("#isoPanel").hidden = !isoLib.enabled;
  $("#isoRows").innerHTML = (isoLib.files || []).length ? isoLib.files.map(f => `<tr>
    <td class="mono">${esc(f.name)}</td><td>${mb(f.size)}</td>
    <td class="wrapc"><div class="row" style="flex-wrap:nowrap"><input class="urlin mono" readonly value="${esc(f.url)}"><button class="ghost sm cpy">Копировать</button></div></td>
    <td><button class="del isodel" data-name="${esc(f.name)}" title="Удалить образ">✕</button></td></tr>`).join("")
    : '<tr><td colspan="4" class="muted">Образов нет — загрузите ISO.</td></tr>';
}
$("#isoRows").addEventListener("click", async e => {
  const inp = e.target.closest("tr")?.querySelector(".urlin");
  if (e.target.classList.contains("cpy") && inp) {
    inp.select();
    try { await navigator.clipboard.writeText(inp.value); e.target.textContent = "Скопировано"; setTimeout(() => e.target.textContent = "Копировать", 1500); }
    catch { /* ссылка выделена — Ctrl+C */ }
  } else if (e.target === inp) inp.select();
  const b = e.target.closest(".isodel");
  if (!b) return;
  if (b.dataset.armed) { const r = await api("/api/iso/delete", { name: b.dataset.name }); $("#isoMsg").textContent = r.ok ? "Образ удалён." : (r.message || r.error || "Ошибка"); refreshIsoLib(); }
  else { b.dataset.armed = 1; b.textContent = "удалить?"; setTimeout(() => { delete b.dataset.armed; b.textContent = "✕"; }, 3000); }
});
$("#isoUploadBtn").onclick = () => $("#isoUpload").click();
$("#isoUpload").onchange = e => { const f = e.target.files[0]; e.target.value = ""; if (f) uploadIso(f); };
function uploadIso(f) {
  const name = f.name.replace(/[^A-Za-z0-9._-]/g, "_");
  const bar = $("#isoBar"), msg = $("#isoMsg");
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/iso/upload?name=" + encodeURIComponent(name));
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  bar.hidden = false; bar.value = 0; $("#isoUploadBtn").disabled = true;
  const done = text => { bar.hidden = true; $("#isoUploadBtn").disabled = false; msg.textContent = text; refreshIsoLib(); };
  xhr.upload.onprogress = ev => { if (ev.lengthComputable) { bar.value = ev.loaded * 100 / ev.total; msg.textContent = `Загрузка ${name}: ${mb(ev.loaded)} из ${mb(ev.total)}`; } };
  xhr.onload = () => {
    let r = {}; try { r = JSON.parse(xhr.responseText); } catch { }
    done(xhr.status === 200 ? `Загружено: ${name}. Ссылка готова в таблице ниже.` : (r.message || r.error || "Ошибка загрузки (HTTP " + xhr.status + ")"));
  };
  xhr.upload.onload = () => { bar.removeAttribute("value"); msg.textContent = `Файл передан (${mb(f.size)}), жду подтверждения сервера…`; };
  xhr.onerror = () => done("Загрузка прервана (сеть или лимит размера)");
  xhr.send(f);
}
function showMedia(r) {
  const cd = (r.media || []).filter(m => m.types.includes("CD") || m.types.includes("DVD"));
  $("#vmStatus").innerHTML = (r.ok ? "" : `<div class="bad">${esc(r.message || "Ошибка")}</div>`) +
    (r.ok && r.message ? `<div>${esc(r.message)}</div>` : "") +
    cd.map(m => {
      const state = m.verified === false ? "статус не подтверждён" + (m.image ? ", запрошен " + m.image : "")
        : m.inserted ? "подключён " + (m.image || "") : "не подключён";
      return `<div class="muted">${esc(m.name || "CD/DVD")}: ${esc(state)}</div>`;
    }).join("");
  if (!r.ok && r.manual_smb) {
    $("#vmStatus").insertAdjacentHTML("beforeend", `<fieldset><legend>Подключение вручную по SMB</legend>
      <div class="grid">
        <label class="f"><span>Share Host</span><input readonly value="${esc(r.manual_smb.host)}"></label>
        <label class="f wide"><span>Path to Image</span><input readonly value="${esc(r.manual_smb.path)}"></label>
      </div>
      <div>В BMC откройте Virtual Media → CD-ROM Image. Оставьте User и Password пустыми.
        Нажмите Save → Mount → Refresh Status. Разовая загрузка не задана.</div>
    </fieldset>`);
    $("#vmStatus").querySelectorAll("input").forEach(field => field.onclick = () => field.select());
  }
}
async function mediaCall(body) {
  const ip = dlgIp;
  if (!(await saveCreds())) return;
  if (dlgIp !== ip) return;
  $("#vmStatus").textContent = "Выполняю…";
  const result = await api("/api/media", { ip, ...body });
  if (dlgIp === ip) showMedia(result);
}
$("#isoStatus").onclick = () => mediaCall({ action: "status" });
$("#isoEject").onclick = () => mediaCall({ action: "eject" });
$("#isoBootOnce").onclick = () => mediaCall({ action: "boot_cd" });
$("#isoInsert").onclick = () => {
  const file = $("#isoFile").value, url = $("#isoUrl").value.trim();
  if (!file && !url) { $("#vmStatus").innerHTML = '<div class="bad">Выберите образ или укажите URL</div>'; return; }
  const f = dlgFiles.find(x => x.name === file);
  const fromLib = !!(f && url === f.url);
  mediaCall({ action: "insert", file: fromLib || !url ? file : null, url: fromLib ? null : (url || null), boot_once: $("#isoBoot").checked });
};
$("#hnSave").onclick = async () => {
  const msg = $("#hnStatus"); msg.textContent = "Сохранение…";
  const v = id => $(id).value.trim();
  const r = await api("/api/hostnet", { ip: dlgIp, host_ip: v("#hnAddr"), host_mask: v("#hnMask"),
    host_gw: v("#hnGw"), host_dns: v("#hnDns"), host_hostname: v("#hnHost") });
  if (!r.ok) { msg.innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`; return; }
  await refresh(); msg.textContent = r.message || "Сохранено";
};
$("#hnResolve").onclick = async () => {
  const msg = $("#hnStatus");
  const r = await api("/api/resolve", { ip: dlgIp });
  msg.textContent = r.message || r.error || "";
  refresh();
};
$("#dlgGo").onclick = async () => {
  if (!(await saveCreds())) return;
  const r = await api("/api/collect", { ip: dlgIp });
  $("#dlgMsg").textContent = r.message || ""; refresh();
  if (dlgIp) loadUid(dlgIp);
};
$("#dlgForget").onclick = async () => { await api("/api/creds", { ip: dlgIp, clear: true }); $("#dlgUser").value = ""; $("#dlgMsg").textContent = "Логин удалён"; refresh(); };
$("#pwrOn").onclick = () => powerCall("on");
$("#pwrReset").onclick = () => powerCall("reset");
$("#pwrOff").onclick = () => powerCall("off");
$("#pwrHardOff").onclick = () => powerCall("hard_off");
$("#uidOn").onclick = () => uidCall("on");
$("#uidOff").onclick = () => uidCall("off");
$("#rackSave").onclick = async () => {
  if (!dlgIp) return;
  const msg = $("#rackStatus"), val = $("#dlgRack").value.trim();
  msg.textContent = "Сохранение…";
  const r = await api("/api/note", { ip: dlgIp, rack: val });
  if (!r.ok) { msg.innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`; return; }
  const h = hosts.find(x => x.ip === dlgIp); if (h) h.rack = val;
  refresh(); msg.textContent = "Стойка сохранена";
};
$("#dlgClose").onclick = () => $("#dlg").close();
$("#dlg").addEventListener("close", () => { dlgIp = null; $("#dlgPass").value = ""; uidState = undefined; ctlBusy = false; });
$("#collectAllBtn").onclick = async () => { const r = await api("/api/collect", { all: true }); $("#msg").textContent = r.message || ""; refresh(); };
$("#rows").addEventListener("click", e => { const b = e.target.closest(".bmcbtn"); if (b) openDlg(b.dataset.ip); });

$("#scanBtn").onclick = async () => {
  const t = $("#targets").value.trim();
  const r = await api("/api/scan", { targets: t || null });
  $("#msg").textContent = r.message || "";
  refresh();
};
$("#rows").addEventListener("keydown", e => { if (e.key === "Enter" && e.target.classList.contains("note")) e.target.blur(); });
$("#rows").addEventListener("change", e => {
  if (e.target.classList.contains("note")) {
    const { ip, f } = e.target.dataset, h = hosts.find(x => x.ip === ip);
    if (h) h[f] = e.target.value;
    api("/api/note", { ip, [f]: e.target.value });
  }
});
$("#rows").addEventListener("click", async e => {
  const b = e.target.closest(".del");
  if (!b) return;
  if (b.dataset.armed) { await api("/api/delete", { ip: b.dataset.ip }); refresh(); }
  else { b.dataset.armed = 1; b.textContent = "удалить?"; setTimeout(() => { delete b.dataset.armed; b.textContent = "✕"; }, 3000); }
});
document.querySelectorAll("th[data-k]").forEach(th => th.onclick = () => {
  const k = th.dataset.k; sortDir = sortKey === k ? -sortDir : 1; sortKey = k; render();
});
$("#exportBtn").onclick = async () => {
  const cols = ["ip", "name", "rack", "note", "mac", "vendor", "product", "online", "last_seen"];
  const csv = [cols.join(",")].concat(hosts.map(h =>
    cols.map(c => `"${String(c === "last_seen" ? fmt(h[c]) : h[c] ?? "").replace(/"/g, '""')}"`).join(","))).join("\n");
  try { await navigator.clipboard.writeText(csv); $("#msg").textContent = "CSV скопирован в буфер обмена."; }
  catch { $("#msg").textContent = "Не удалось скопировать: используйте GET /api/hosts"; }
};
// --- коммутаторы ---
const fmtBytes = n => { n = +n || 0; const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
function renderSwitches() {
  const badge = $("#swNavCount");
  badge.textContent = switches.length ? switches.length : "";
  badge.hidden = !switches.length;
  if (swDefaults.community && !$("#swComm").value) $("#swComm").placeholder = "пусто — community из конфига";
  if (swDefaults.snmp_user && !$("#swUser").value) $("#swUser").placeholder = swDefaults.snmp_user;
  if (!swProtoInit && swDefaults.snmp_auth_proto) {
    const setSel = (id, v) => { if ([...$(id).options].some(o => o.value === v)) $(id).value = v; };
    setSel("#swAuthProto", swDefaults.snmp_auth_proto);
    setSel("#swPrivProto", swDefaults.snmp_priv_proto);
    swProtoInit = true;
  }
  $("#swRows").innerHTML = switches.length ? switches.map(s => {
    const busy = swPolling.includes(s.id);
    const name = s.name || s.sys_name || s.ip;
    const model = s.model || "";
    const modelShort = s.vendor && model.toLowerCase().startsWith(s.vendor.toLowerCase())
      ? model.slice(s.vendor.length).trim() : model;
    return `<tr>
      <td><div class="sw-name">${esc(name)}</div><div class="mono sub">${esc(s.ip)} · SNMP ${esc(s.snmp_version)}</div></td>
      <td class="wrapc">${s.vendor || model ? `<div>${esc(s.vendor || "")} <b>${esc(modelShort)}</b></div><div class="sub">${esc(s.os_version || "")}</div>` : '<span class="muted">—</span>'}</td>
      <td>${s.last_seen ? `<b>${s.ports_up}</b> / ${s.ports_total}${s.uplinks ? `<div class="sub">магистралей: ${s.uplinks}</div>` : ""}` : '<span class="muted">—</span>'}</td>
      <td>${s.last_seen ? s.mac_count : '<span class="muted">—</span>'}</td>
      <td class="wrapc sw-status">${busy ? '<span class="spin"></span>опрос…' : s.last_error ? `<span class="bad" title="${esc(s.last_error)}">⚠ ${esc(s.last_error).slice(0, 80)}</span>` : s.last_seen ? esc(ago(s.last_seen)) : '<span class="muted">не опрашивался</span>'}</td>
      <td><div class="row" style="flex-wrap:nowrap"><button class="ghost sm swPorts" data-id="${s.id}">Порты</button><button class="ghost sm swPoll" data-id="${s.id}" ${busy ? "disabled" : ""}>Опросить</button><button class="del swDel" data-id="${s.id}" title="Удалить коммутатор">${swArmed === s.id ? "удалить?" : "✕"}</button></div></td>
    </tr>`;
  }).join("") : '<tr><td colspan="6" class="muted">Коммутаторов пока нет — нажмите «Добавить коммутатор».</td></tr>';
}
function syncSwVer() {
  const v3 = $("#swVer").value === "3";
  $("#swV2Box").hidden = v3;
  $("#swV3Box").hidden = !v3;
}
$("#swVer").onchange = syncSwVer;
function openSwAdd() {
  $("#swAddMsg").textContent = "";
  $("#swIp").value = ""; $("#swName").value = ""; $("#swAuthPass").value = ""; $("#swPrivPass").value = "";
  syncSwVer();
  $("#swAddDlg").showModal();
}
$("#swAddBtn").onclick = openSwAdd;
const closeSwAdd = () => $("#swAddDlg").close();
$("#swAddClose").onclick = closeSwAdd;
$("#swAddCancel").onclick = closeSwAdd;
$("#swAddDlg").addEventListener("close", () => { $("#swAuthPass").value = ""; $("#swPrivPass").value = ""; });
$("#swAdd").onclick = async () => {
  const v = id => $(id).value.trim();
  const msg = $("#swAddMsg");
  if (!v("#swIp")) { msg.innerHTML = '<span class="bad">Укажите IP-адрес коммутатора.</span>'; return; }
  const body = { ip: v("#swIp"), name: v("#swName"), snmp_version: $("#swVer").value,
    community: v("#swComm"), snmp_user: v("#swUser"),
    snmp_auth_proto: $("#swAuthProto").value, snmp_priv_proto: $("#swPrivProto").value,
    snmp_auth_pass: v("#swAuthPass"), snmp_priv_pass: v("#swPrivPass") };
  msg.textContent = "Добавляю…";
  const r = await api("/api/switches", body);
  if (!r.ok) { msg.innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`; return; }
  $("#swMsg").textContent = r.message || "Коммутатор добавлен";
  $("#swAddDlg").close();
  refresh();
};
$("#swPollAll").onclick = async () => {
  const r = await api("/api/switches/poll", { all: true });
  $("#swMsg").textContent = r.message || r.error || ""; refresh();
};
$("#swRows").addEventListener("click", async e => {
  const poll = e.target.closest(".swPoll"), del = e.target.closest(".swDel"), ports = e.target.closest(".swPorts");
  if (poll) { const r = await api("/api/switches/poll", { id: +poll.dataset.id }); $("#swMsg").textContent = r.message || r.error || ""; refresh(); }
  else if (ports) { openSwPorts(+ports.dataset.id); }
  else if (del) {
    const id = +del.dataset.id;
    if (swArmed === id) { swArmed = null; const r = await api("/api/switches/delete", { id }); $("#swMsg").textContent = r.message || r.error || ""; refresh(); }
    else { swArmed = id; renderSwitches(); setTimeout(() => { if (swArmed === id) { swArmed = null; renderSwitches(); } }, 3000); }
  }
});
async function openSwPorts(id) {
  $("#swDlgTitle").textContent = "Коммутатор"; $("#swDlgBody").innerHTML = '<div class="sw-empty">Загрузка…</div>'; $("#swDlg").showModal();
  const r = await api("/api/switch_ports?id=" + id);
  if (r.error) { $("#swDlgBody").innerHTML = `<div class="sw-empty bad">${esc(r.error)}</div>`; return; }
  const s = r.switch;
  const ports = r.ports || [], fdb = r.fdb || [];
  const model = s.model || "";
  const modelShort = s.vendor && model.toLowerCase().startsWith(s.vendor.toLowerCase())
    ? model.slice(s.vendor.length).trim() : model;
  const upCount = ports.filter(p => p.oper_up).length;
  const uplinkCount = ports.filter(p => p.is_uplink).length;
  const title = s.name || s.sys_name || s.ip;
  $("#swDlgTitle").textContent = `${title} — ${s.ip}`;
  const portRows = ports.map(p => {
    const alias = p.alias || p.name;
    const errs = (p.in_errors || 0) + (p.out_errors || 0);
    const traffic = `${fmtBytes(p.in_octets)} / ${fmtBytes(p.out_octets)}`;
    return `<tr>
      <td class="portcell"><b>${esc(p.name)}</b>${p.is_uplink ? ' <span class="pill warn">магистраль</span>' : ""}${alias && alias !== p.name ? `<div class="sub" title="${esc(alias)}">${esc(alias)}</div>` : ""}</td>
      <td><span class="pill ${p.oper_up ? "ok" : "off"}">${p.oper_up ? "up" : "down"}</span></td>
      <td class="num">${p.speed_mbps ? esc(p.speed_mbps) + " Мбит/с" : "—"}</td>
      <td class="num ${p.mac_count ? "on" : ""}">${p.mac_count || "—"}</td>
      <td class="num" title="Всего принято / передано с момента загрузки коммутатора">${traffic}</td>
      <td class="num ${errs ? "on" : ""}">${errs ? `<span class="${errs ? "warn" : ""}">${p.in_errors || 0} / ${p.out_errors || 0}</span>` : "—"}</td>
    </tr>`;
  }).join("");
  const fdbRows = fdb.map(f => `<tr>
      <td class="mono">${esc(f.mac)}</td>
      <td class="num vlan">${f.vlan || "—"}</td>
      <td>${esc(f.port_name || "#" + f.if_index)}${f.is_uplink ? ' <span class="pill warn">магистраль</span>' : ""}</td>
    </tr>`).join("");
  $("#swDlgBody").innerHTML = `
    <div class="sw-sum">
      <span>${esc([s.vendor ? (s.vendor === modelShort ? s.vendor : s.vendor + " " + modelShort) : modelShort, s.os_version].filter(Boolean).join(" · "))}</span>
      <span class="pill ok">порты up ${upCount} / ${ports.length}</span>
      <span class="pill">MAC ${s.mac_count ?? fdb.length}</span>
      ${uplinkCount ? `<span class="pill warn">магистралей ${uplinkCount}</span>` : ""}
      <span class="muted">обновлено: ${s.last_seen ? esc(ago(s.last_seen)) : "—"}</span>
    </div>
    <div class="sw-tabs" role="tablist">
      <button data-swtab="ports" class="on">Порты · ${ports.length}</button>
      <button data-swtab="fdb">MAC-таблица · ${s.mac_count ?? fdb.length}</button>
    </div>
    <div id="swPanePorts" class="sw-pane">
      <div class="sw-scroll">
        <table class="sw-table">
          <thead><tr><th>Порт</th><th>Линк</th><th style="text-align:right">Скорость</th><th style="text-align:right">MAC на порту</th><th style="text-align:right">Трафик вход / выход, всего</th><th style="text-align:right">Ошибки вход / выход</th></tr></thead>
          <tbody>${portRows || '<tr><td colspan="6"><div class="sw-empty">Нет портов (коммутатор ещё не опрашивался).</div></td></tr>'}</tbody>
        </table>
      </div>
    </div>
    <div id="swPaneFdb" class="sw-pane" hidden>
      <div class="sw-tools"><input type="text" id="swFdbQ" placeholder="Поиск: MAC, VLAN или порт…" autocomplete="off" spellcheck="false"></div>
      <div class="sw-scroll">
        <table class="sw-table">
          <thead><tr><th>MAC-адрес</th><th style="text-align:right">VLAN</th><th>Порт</th></tr></thead>
          <tbody id="swFdbRows">${fdbRows || '<tr><td colspan="3"><div class="sw-empty">MAC-таблица пуста.</div></td></tr>'}</tbody>
        </table>
      </div>
      ${fdb.length >= 500 ? '<div class="muted" style="font-size:11px;margin-top:6px">Показаны первые 500 записей.</div>' : ""}
    </div>`;
  const panes = { ports: $("#swPanePorts"), fdb: $("#swPaneFdb") };
  $("#swDlgBody").querySelectorAll(".sw-tabs button").forEach(b => b.onclick = () => {
    $("#swDlgBody").querySelectorAll(".sw-tabs button").forEach(x => x.classList.toggle("on", x === b));
    for (const [k, el] of Object.entries(panes)) el.hidden = k !== b.dataset.swtab;
  });
  const fq = $("#swFdbQ");
  if (fq) fq.oninput = () => {
    const q = fq.value.trim().toLowerCase();
    const rows = $("#swFdbRows").querySelectorAll("tr");
    if (!fdb.length) return;
    let shown = 0;
    rows.forEach(tr => {
      const ok = !q || tr.textContent.toLowerCase().includes(q);
      tr.hidden = !ok; if (ok) shown++;
    });
    if (q && !shown) {
      if (!$("#swFdbRows .sw-empty")) {
        const tr = document.createElement("tr");
        tr.className = "fdb-nomatch";
        tr.innerHTML = '<td colspan="3"><div class="sw-empty">Ничего не найдено.</div></td>';
        $("#swFdbRows").appendChild(tr);
      }
    } else $("#swFdbRows").querySelector(".fdb-nomatch")?.closest("tr")?.remove();
  };
}
$("#swDlgClose").onclick = () => $("#swDlg").close();

// --- навигация по разделам ---
function setPage(page) {
  document.querySelectorAll(".navbtn").forEach(b => b.classList.toggle("on", b.dataset.page === page));
  $("#pageServers").hidden = page !== "servers";
  $("#pageSwitches").hidden = page !== "switches";
  try { localStorage.setItem("ipmi_page", page); } catch { }
}
document.querySelectorAll(".navbtn").forEach(b => b.onclick = () => setPage(b.dataset.page));
try { if (localStorage.getItem("ipmi_page") === "switches") setPage("switches"); } catch { }

refresh();
refreshIsoLib();
setInterval(refresh, 4000);
