const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtShort = t => t ? new Date(t * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—";
const fmt = t => t ? new Date(t * 1000).toLocaleString("ru-RU") : "—";
let collecting = [], defaultCreds = false, dlgIp = null;
let energy = null, energyRequest = 0;
let sensors = [], sensorPolling = [], sensorDefaults = {}, sensorEditor = null;
let upsList = [], upsPolling = [], upsDefaults = {}, upsEditor = null;
let uidState, ctlBusy = false;
let hosts = [], scans = [], sortKey = "ip", sortDir = 1, wasRunning = false;
let switches = [], swPolling = [], swDefaults = {}, swArmed = null, swForm = null;
let dragIp = null;
let me = { username: "", role: "", admin: false };
let users = [];
let userEditId = null;
let userSelected = new Set();
let curPage = "servers";

const ipNum = ip => ip.split(".").reduce((a, b) => a * 256 + +b, 0);

async function api(path, body) {
  const opt = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.message) data.message = data.error || ("HTTP " + r.status);
  if (data && typeof data === "object") {
    Object.defineProperty(data, "_status", { value: r.status, enumerable: false, configurable: true });
  }
  return data;
}

const shortCpu = m => String(m || "").replace(/\((R|TM)\)/g, "").replace(/\s+CPU\b/, "").replace(/\s+/g, " ").trim();
const fmtGiB = g => g >= 1024 ? (g / 1024).toFixed(g % 1024 ? 1 : 0) + " ТиБ" : Math.round(g * 10) / 10 + " ГиБ";
const vendorOf = h => h.info?.system?.manufacturer || h.vendor;
const modelOf = h => h.info?.system?.model || h.product;
function hwLines(h) {
  const s = h.info?.system || {}, out = [];
  if (s.memory_gib) out.push(fmtGiB(s.memory_gib));
  if (s.cpu_model) out.push((s.cpu_count ? s.cpu_count + "× " : "") + shortCpu(s.cpu_model).replace(/^Intel Xeon /i, "").split(" @")[0]);
  return out.length ? line(out.join(" · "), "sub", [out.join(" · "), s.cpu_model].filter(Boolean).join("\n")) : "";
}
function line(text, cls = "", title = text) {
  return `<div class="clip ${cls}" title="${esc(title)}">${esc(text)}</div>`;
}
function hostNetwork(h) {
  const links = [...(h.links || [])].sort((a,b) => Number(b.addr_role === "host") - Number(a.addr_role === "host"));
  const host = [h.host_ip, h.host_hostname].filter(Boolean).join(" · ");
  const ports = links.map(l => [l.port_name, l.switch_name || l.switch_ip, l.vlan && `VLAN ${l.vlan}`,
    l.addr_role !== "host" && "BMC", l.is_uplink && "магистраль"].filter(Boolean).join(" · "));
  const detail = ports.map((port, idx) => [port, links[idx].addr_mac].filter(Boolean).join(" · ")).join("\n");
  return line(host || "—", host ? "" : "muted") + (ports.length ? line(ports[0], "sub", detail) : "");
}
const icon = d => `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${d}"/></svg>`;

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
const searchText = h => [h.ip, h.mac, h.host_ip, h.host_hostname, h.name, h.rack, h.note, vendorOf(h), modelOf(h), h.info?.system?.serial, h.info?.system?.hostname, ...(h.addresses || []).map(a => a.mac), ...(h.links || []).map(l => l.switch_name + " " + l.port_name)].join(" ").toLowerCase();
const rackOf = h => (h.rack || "").trim();
function rackGroups() {
  const map = new Map();
  hosts.forEach(h => { const k = rackOf(h); if (!map.has(k)) map.set(k, []); map.get(k).push(h); });
  return [...map.keys()].sort((a, b) => (a || "\uffff").localeCompare(b || "\uffff", "ru"))
    .map(name => ({ name, hosts: map.get(name).sort((a, b) => ipNum(a.ip) - ipNum(b.ip)) }));
}

// Сериализация DOM меняет кавычки и пробелы. Сравниваем исходные шаблоны,
// чтобы фоновое обновление не сбрасывало фокус и перетаскивание.
const templates = new WeakMap();
function setHtml(el, html) {
  if (!el || templates.get(el) === html) return;
  const active = document.activeElement;
  const row = active?.closest("tr[data-ip]");
  const restore = row && el.contains(row) && (active.matches("a") ? "a" : active.matches(".del") ? ".del" : ".bmcbtn");
  el.innerHTML = html;
  templates.set(el, html);
  if (restore) {
    const target = el.querySelector(`tr[data-ip="${CSS.escape(row.dataset.ip)}"] ${restore}`);
    (target || $("#q")).focus({ preventScroll: true });
  }
}
let toastTimer = null;
function toast(text, bad = false) {
  const t = $("#toast"); if (!t || !text) return;
  t.textContent = text; t.className = "toast" + (bad ? " bad" : ""); t.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 4500);
}
let confirmResolve = null;
function askConfirm(text, okLabel = "Подтвердить") {
  return new Promise(resolve => {
    $("#confirmText").textContent = text;
    $("#confirmOk").textContent = okLabel;
    confirmResolve = resolve;
    $("#confirmDlg").showModal();
  });
}
function resolveConfirm(value) {
  const r = confirmResolve; confirmResolve = null;
  $("#confirmDlg").close();
  if (r) r(value);
}
$("#confirmOk").onclick = () => resolveConfirm(true);
$("#confirmCancel").onclick = () => resolveConfirm(false);
$("#confirmDlg").addEventListener("close", () => { if (confirmResolve) { const r = confirmResolve; confirmResolve = null; r(false); } });

function renderFilterOptions() {
  const racks = [...new Set(hosts.map(rackOf).filter(Boolean))].sort((a, b) => a.localeCompare(b, "ru"));
  const sel = $("#rackFilter"), curRack = sel.value;
  setHtml(sel, '<option value="">Все стойки</option>' +
    racks.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join("") +
    '<option value="__none__">Без стойки</option>');
  sel.value = [...sel.options].some(o => o.value === curRack) ? curRack : "";
  setHtml($("#rackList"), racks.map(r => `<option value="${esc(r)}"></option>`).join(""));
  const vendors = [...new Set(hosts.map(h => vendorOf(h) || "неизвестно"))].sort((a, b) => a.localeCompare(b, "ru"));
  const vsel = $("#vendorFilter"), curVendor = vsel.value;
  setHtml(vsel, '<option value="">Все производители</option>' +
    vendors.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join(""));
  vsel.value = [...vsel.options].some(o => o.value === curVendor) ? curVendor : "";
  return { rack: sel.value, vendor: vsel.value };
}

function render() {
  const q = $("#q").value.trim().toLowerCase(), only = $("#onlyOnline").checked;
  const { rack: rackSel, vendor: vendorSel } = renderFilterOptions();
  const shown = hosts.filter(h => (!only || h.online) &&
    (!vendorSel || (vendorOf(h) || "неизвестно") === vendorSel) &&
    (!rackSel || (rackSel === "__none__" ? !rackOf(h) : rackOf(h) === rackSel)) &&
    (!q || searchText(h).includes(q)));
  const cmp = (a, b) => {
    let x, y;
    if (sortKey === "ip") { x = ipNum(a.ip); y = ipNum(b.ip); }
    else if (sortKey === "vendor") { x = vendorOf(a) || ""; y = vendorOf(b) || ""; }
    else if (sortKey === "last_seen") { x = a.last_seen || 0; y = b.last_seen || 0; }
    else { x = a[sortKey] || ""; y = b[sortKey] || ""; }
    return x > y ? sortDir : x < y ? -sortDir : 0;
  };
  const sorted = [...shown].sort(cmp);
  const group = $("#groupRacks").checked;
  if (group) sorted.sort((a, b) => (rackOf(a) || "\uffff").localeCompare(rackOf(b) || "\uffff", "ru") || cmp(a, b));
  const byRack = sortKey === "rack";
  $("#rackSort").hidden = !hosts.some(rackOf) && !byRack;
  $("#rackSort").classList.toggle("sort-asc", byRack && sortDir > 0);
  $("#rackSort").classList.toggle("sort-desc", byRack && sortDir < 0);
  document.querySelectorAll("th[data-k]").forEach(th => {
    if (th.dataset.k === sortKey || (byRack && th.dataset.k === "name")) th.setAttribute("aria-sort", sortDir > 0 ? "ascending" : "descending");
    else th.removeAttribute("aria-sort");
    th.classList.toggle("sort-asc", th.dataset.k === sortKey && sortDir > 0);
    th.classList.toggle("sort-desc", th.dataset.k === sortKey && sortDir < 0);
  });
  const count = hosts.length ? `Показано ${shown.length} из ${hosts.length}` : "";
  if ($("#count").textContent !== count) $("#count").textContent = count;
  $("#resetFilters").hidden = !(q || only || group || rackSel || vendorSel);
  $("#exportBtn").disabled = !hosts.length;
  const rowHtml = h => {
    const i = h.data.ipmi, rf = h.data.redfish;
    const ver = i && !i.completion_code ? [i.ipmi_v15 && "1.5", i.ipmi_v2 && "2.0"].filter(Boolean).join(" / ") : (i ? "?" : "ASF");
    const vendor = vendorOf(h), model = modelOf(h);
    const power = h.info?.system?.power_state;
    const busy = collecting.includes(h.ip);
    const hardware = model?.startsWith(vendor) ? model : [vendor, model].filter(Boolean).join(" ");
    const protocols = `IPMI ${ver}${rf ? " · Redfish" : ""}`;
    const details = [authTitle(i), rf && `Redfish ${rf.version || ""}`].filter(Boolean).join("\n");
    const watts = h.info?.power_watts;
    const status = power === "On" ? "Вкл" : power === "Off" ? "Выкл" : power || "—";
    const note = h.info_error ? `⚠ ${h.info_error}` : h.note;
    return `<tr data-ip="${esc(h.ip)}" class="${h.online ? "" : "offline"}">
      <td class="srvcell">
        <div class="srvname"><span class="dot" role="img" aria-label="${h.online ? "В сети" : "Нет ответа"}" title="${h.online ? "В сети" : "Нет ответа"}"></span><b class="clip" title="${esc(h.name)}">${esc(h.name || "Без названия")}</b></div>
        <div class="sub clip" title="${esc([h.rack, h.info_error, h.note].filter(Boolean).join(" · "))}">${h.rack ? `<span class="pill rackpill">${esc(h.rack)}</span>` : ""}<span class="${h.info_error ? "bad" : ""}">${esc(note)}</span></div>
      </td>
      <td class="ipcell" data-label="BMC / IP">
        <a class="mono" href="https://${esc(h.ip)}/" target="_blank" rel="noopener">${esc(h.ip)}</a>
        <div class="mono sub">${esc(h.mac || "")}</div>
      </td>
      <td class="hw" data-label="Оборудование">${line(hardware || "—")}${hwLines(h)}</td>
      <td class="netcell" data-label="Хост / порт">${hostNetwork(h)}</td>
      <td data-label="Питание">
        <div class="power clip ${power === "On" ? "running" : ""}">${icon("M12 3v9m-5-7a9 9 0 1 0 10 0")}${esc(status)}
          ${watts != null && !i?.auth_none ? `<span class="sub" title="${esc(fmtShort(h.info_at))}">${esc(watts)} Вт</span>` : ""}
          ${i?.auth_none ? '<span class="bad" title="BMC допускает вход без пароля">без пароля</span>' : ""}
        </div>
        ${line(protocols, "sub protocols", [protocols, details].join("\n"))}
      </td>
      <td class="timecell" data-label="Опрос" title="Впервые: ${esc(fmt(h.first_seen))}&#10;Последний ответ: ${esc(fmt(h.last_seen))}">${busy ? '<span class="spin"></span>сбор…' : esc(ago(h.last_seen)).replace(" назад", '<span class="ago-tail"> назад</span>')}</td>
      <td><div class="row host-actions">
        ${me.admin ? `<button class="del" data-ip="${esc(h.ip)}" aria-label="Удалить ${esc(h.ip)} из списка" title="Удалить из списка">${icon("M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15m-8 4v7m4-7v7")}</button>` : ""}
        <button class="bmcbtn" data-ip="${esc(h.ip)}" aria-label="Открыть карточку ${esc(h.ip)}" title="Открыть карточку">${icon("m9 5 7 7-7 7")}</button>
      </div></td>
    </tr>`;
  };
  let rowsHtml;
  if (!sorted.length) rowsHtml = `<tr><td colspan="7" class="muted empty-cell">${hosts.length ? "<strong>Нет совпадений</strong>Измените запрос или сбросьте фильтры." : "<strong>Список серверов пуст</strong>После сканирования здесь появятся найденные серверы."}</td></tr>`;
  else if (group) {
    rowsHtml = "";
    let curRack = null;
    for (const h of sorted) {
      const rk = rackOf(h);
      if (rk !== curRack) {
        curRack = rk;
        const n = sorted.filter(x => rackOf(x) === rk).length;
        rowsHtml += `<tr class="rack-head"><td colspan="7"><b>${esc(rk || "Без стойки")}</b> <span class="muted">· серверов: ${n}</span></td></tr>`;
      }
      rowsHtml += rowHtml(h);
    }
  } else rowsHtml = sorted.map(rowHtml).join("");
  setHtml($("#rows"), rowsHtml);
}

function renderScanRows(tbody, list) {
  if (!tbody) return;
  setHtml(tbody, list.length ? list.map(s => `<tr>
    <td>${esc(fmt(s.started))}</td>
    <td>${s.finished ? (s.finished - s.started).toFixed(1) + " с" : "…"}</td>
    <td class="mono wrapc">${esc((s.targets || []).join(" "))}</td>
    <td>${s.found ?? "—"}</td><td>${s.new ?? "—"}</td>
    <td class="bad">${esc(s.error || "")}</td></tr>`).join("")
    : '<tr><td colspan="6" class="muted empty-cell">Сканов пока не было.</td></tr>');
}

const energyPeriods = [
  ["hour", "За час"], ["day", "За сутки"], ["week", "За неделю"],
  ["month", "За месяц"], ["all", "Всего"]
];
const kWh = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 3 });
function energyMetrics(values) {
  return energyPeriods.map(([key, label]) => {
    const value = values?.[key];
    const reading = Number.isFinite(value) ? `${kWh.format(value)} <small>кВт·ч</small>` : "—";
    return `<div><dt>${label}</dt><dd>${reading}</dd></div>`;
  }).join("");
}
async function refreshEnergy() {
  const request = ++energyRequest;
  const data = await api("/api/energy").catch(() => null);
  if (request !== energyRequest) return;
  if (data?.by_host && data.total && energyPeriods.every(([key]) => Number.isFinite(data.total[key]))) {
    energy = data;
  }
  const hasData = energy && Object.keys(energy.by_host).length > 0;
  $("#energyNote").textContent = !energy ? "Не удалось загрузить данные об электроэнергии." :
    hasData ? "Суммарно по серверам · месяц — 30 дней · учёт с первого замера" :
    "Данные появятся после первого успешного замера мощности BMC.";
  setHtml($("#overviewEnergy"), energyMetrics(hasData ? energy.total : null));
  renderDlg();
}

function renderOverview() {
  const online = hosts.filter(h => h.online).length;
  const withData = hosts.filter(h => h.info).length;
  const withRf = hosts.filter(h => h.data.redfish).length;
  const errors = hosts.filter(h => h.info_error).length;
  const on = hosts.filter(h => h.info?.system?.power_state === "On").length;
  const off = hosts.filter(h => h.info?.system?.power_state === "Off").length;
  const withPower = hosts.filter(h => typeof h.info?.power_watts === "number");
  const powerSum = withPower.reduce((a, h) => a + h.info.power_watts, 0);
  const swOn = switches.reduce((a, s) => a + (s.ports_up || 0), 0);
  const swTotal = switches.reduce((a, s) => a + (s.ports_total || 0), 0);
  const kpi = (label, num, sub = "") => `<div class="kpi"><div class="l">${esc(label)}</div><div class="num">${num}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ""}</div>`;
  setHtml($("#stats"),
    kpi("Всего BMC", hosts.length, `в сети: ${online}`) +
    kpi("С данными", withData, errors ? `ошибок: ${errors}` : "без ошибок") +
    kpi("Redfish", withRf, `IPMI/другое: ${Math.max(0, hosts.length - withRf)}`) +
    kpi("Включено", on, `выключено: ${off}`) +
    kpi("Потребление", withPower.length ? `${powerSum} <small>Вт</small>` : "—", withPower.length ? `по ${withPower.length} серв.` : "BMC не измеряет") +
    kpi("Коммутаторы", switches.length, swTotal ? `портов up: ${swOn} / ${swTotal}` : "нет данных"));
  const groups = rackGroups();
  setHtml($("#overviewRacks"), groups.length ? groups.map(g => {
    const total = g.hosts.length, onl = g.hosts.filter(h => h.online).length;
    const pct = total ? Math.round(onl * 100 / total) : 0;
    return `<button type="button" class="ov-item" data-open-racks="1" title="Открыть стойки">
      <div class="ov-main"><div class="ov-name">${esc(g.name || "Без стойки")}</div>
      <div class="sub">серверов: ${total} · в сети: ${onl}</div></div>
      <span class="ov-bar"><i style="width:${pct}%"></i></span>
    </button>`;
  }).join("") : '<div class="ov-empty muted">Серверов пока нет — запустите скан или добавьте сети в конфиг.</div>');
  const attn = [];
  hosts.forEach(h => {
    if (!h.online) attn.push({ h, why: "не отвечает в последнем скане", cls: "warn", dot: "off" });
    else if (h.info_error) attn.push({ h, why: h.info_error, cls: "bad", dot: "bad" });
    else if (!(h.has_creds || defaultCreds)) attn.push({ h, why: "не заданы логин и пароль BMC", cls: "", dot: "warn" });
    else if (!h.info) attn.push({ h, why: "данные ещё не собраны", cls: "", dot: "warn" });
  });
  setHtml($("#overviewAttention"), attn.length ? attn.slice(0, 10).map(x => `<button type="button" class="attn" data-ip="${esc(x.h.ip)}">
    <span class="dot ${x.dot}"></span>
    <div class="ov-main"><div class="ov-name">${esc(x.h.name || x.h.ip)} <span class="muted mono">${esc(x.h.ip)}</span></div>
    <div class="why ${x.cls}" title="${esc(x.why)}">${esc(x.why)}</div></div>
  </button>`).join("") : '<div class="ov-empty muted">Всё в порядке: ошибок и недоступных серверов нет.</div>');
  renderScanRows($("#overviewScans"), scans.slice(0, 5));
}

function renderHistory() {
  renderScanRows($("#scans"), scans);
}

function renderRacks() {
  const grid = $("#racksGrid"); if (!grid) return;
  const groups = rackGroups();
  if (!groups.length) {
    setHtml(grid, '<div class="panel muted empty-cell">Серверов пока нет — запустите скан.</div>');
    return;
  }
  setHtml(grid, groups.map(g => {
    const onl = g.hosts.filter(h => h.online).length;
    return `<section class="rack-card" data-rack="${esc(g.name)}">
      <div class="rack-card-head"><h3>${esc(g.name || "Без стойки")}</h3>
        <span class="rack-meta">${g.hosts.length} серв. · ${onl} в сети</span></div>
      <div class="rack-hosts">${g.hosts.map(h => {
        const st = h.info?.system?.power_state;
        const model = [vendorOf(h), modelOf(h)].filter(Boolean).join(" ");
        return `<button class="rack-host ${h.online ? "" : "offline"}" draggable="true" data-ip="${esc(h.ip)}" title="Открыть карточку; перетащите в другую стойку">
          <span class="dot"></span>
          <span class="rh-main"><span class="rh-name">${esc(h.name || "Без названия")}</span>
            <span class="rh-sub">${esc(h.ip)} · ${h.online ? "В сети" : "Нет ответа"}${model ? " · " + esc(model) : ""}</span></span>
          ${st ? `<span class="pill ${st === "On" ? "ok" : st === "Off" ? "off" : "warn"}">${st === "On" ? "Вкл" : st === "Off" ? "Выкл" : esc(st)}</span>` : ""}
        </button>`;
      }).join("")}</div>
    </section>`;
  }).join(""));
}

async function moveRack(ip, rack) {
  const h = hosts.find(x => x.ip === ip); if (!h) return;
  if (rackOf(h) === rack) return;
  const r = await api("/api/note", { ip, rack });
  if (!r.ok) { toast(r.message || r.error || "Не удалось изменить стойку", true); return; }
  toast(rack ? `Сервер ${h.name || ip} перемещён в «${rack}»` : `Сервер ${h.name || ip} убран из стойки`);
  await refresh();
}

async function scanNow(targets) {
  const r = await api("/api/scan", { targets });
  if (r.message || r.error) toast(r.message || r.error, !r.ok);
  refresh();
}
async function collectAll() {
  const r = await api("/api/collect", { all: true });
  if (r.message || r.error) toast(r.message || r.error, !r.ok);
  refresh();
}

$("#q").addEventListener("input", render);
$("#onlyOnline").addEventListener("change", render);
$("#rackFilter").addEventListener("change", render);
$("#vendorFilter").addEventListener("change", render);
$("#groupRacks").addEventListener("change", render);
$("#resetFilters").onclick = () => {
  $("#q").value = $("#rackFilter").value = $("#vendorFilter").value = "";
  $("#onlyOnline").checked = $("#groupRacks").checked = false;
  render();
  $("#q").focus();
};
$("#overviewRacks").addEventListener("click", e => { if (e.target.closest("[data-open-racks]")) setPage("racks"); });
$("#overviewAttention").addEventListener("click", e => { const b = e.target.closest("[data-ip]"); if (b) openDlg(b.dataset.ip); });
document.querySelectorAll("[data-goto]").forEach(b => b.onclick = () => setPage(b.dataset.goto));
$("#ovScanBtn").onclick = () => scanNow(null);
$("#ovCollectBtn").onclick = () => collectAll();

const racksGrid = $("#racksGrid");
racksGrid.addEventListener("click", e => { const item = e.target.closest(".rack-host"); if (item) openDlg(item.dataset.ip); });
racksGrid.addEventListener("dragstart", e => {
  const item = e.target.closest(".rack-host"); if (!item) return;
  dragIp = item.dataset.ip; item.classList.add("dragging");
  try { e.dataTransfer.setData("text/plain", dragIp); e.dataTransfer.effectAllowed = "move"; } catch { }
});
racksGrid.addEventListener("dragend", e => {
  dragIp = null;
  const item = e.target.closest(".rack-host"); if (item) item.classList.remove("dragging");
  racksGrid.querySelectorAll(".rack-card.drop-on").forEach(c => c.classList.remove("drop-on"));
});
racksGrid.addEventListener("dragover", e => {
  const card = e.target.closest(".rack-card"); if (!card || !dragIp) return;
  e.preventDefault(); card.classList.add("drop-on");
  try { e.dataTransfer.dropEffect = "move"; } catch { }
});
racksGrid.addEventListener("dragleave", e => {
  const card = e.target.closest(".rack-card");
  if (card && !card.contains(e.relatedTarget)) card.classList.remove("drop-on");
});
racksGrid.addEventListener("drop", e => {
  const card = e.target.closest(".rack-card"); if (!card) return;
  e.preventDefault(); card.classList.remove("drop-on");
  const ip = dragIp || (e.dataTransfer && e.dataTransfer.getData("text/plain")); dragIp = null;
  if (ip) moveRack(ip, card.dataset.rack || "");
});

function resetAccessUi() {
  me = { username: "", role: "", admin: false };
  applyRoleUi();
  hosts = []; scans = []; switches = []; sensors = []; upsList = []; users = []; collecting = [];
  energy = null;
  if ($("#dlg").open) $("#dlg").close();
  dlgIp = null;
  if ($("#userDlg") && $("#userDlg").open) $("#userDlg").close();
  setPage("servers");
  render();
  renderOverview();
  renderClimate(false);
  renderUps(false);
  renderSwitches();
  renderHistory();
  renderUsers();
  renderRacks();
  if ($("#dlg").open) $("#dlg").close();
}

async function refresh() {
  const error = $("#refreshError");
  const meResp = await api("/api/me").catch(() => null);
  if ((meResp && meResp._status === 401) || (meResp?.message || "").startsWith("HTTP 401")) {
    error.textContent = "Сессия недействительна — обновите страницу и войдите снова.";
    error.hidden = false;
    resetAccessUi();
    $("#status").textContent = "Нет доступа";
    $("#status").title = "";
    $("#status").className = "pill statuspill warn";
    return;
  }
  if (!meResp || typeof meResp.username !== "string") {
    if (error.hidden) error.textContent = "Не удалось обновить панель. Данные могут быть устаревшими. Повторяем автоматически.";
    error.hidden = false;
    $("#status").textContent = "Нет обновлений";
    $("#status").title = "";
    $("#status").className = "pill statuspill warn";
    return;
  }
  const wasAdmin = !!me.admin;
  if (meResp.username !== me.username || !!meResp.admin !== wasAdmin || meResp.role !== me.role) {
    me = meResp;
    applyRoleUi();
    if (wasAdmin && !me.admin) {
      users = []; switches = []; sensors = []; upsList = []; scans = [];
      renderUsers(); renderSwitches(); renderClimate(false); renderUps(false);
      renderHistory(); renderOverview();
      if (curTab === "aiBox") showTab("tabInfo");
      if (ADMIN_PAGES.includes(curPage)) setPage("servers");
      if ($("#userDlg") && $("#userDlg").open) $("#userDlg").close();
    }
  }
  const admin = !!me.admin;
  const [st, h, sc, sw, sn, power] = await Promise.all([
    api("/api/status"), api("/api/hosts"),
    admin ? api("/api/scans") : Promise.resolve([]),
    admin ? api("/api/switches") : Promise.resolve({ switches: [], defaults: {} }),
    admin ? api("/api/sensors").catch(() => null) : Promise.resolve(null),
    admin ? api("/api/ups").catch(() => null) : Promise.resolve(null)
  ]).catch(() => []);
  if (!Array.isArray(st?.collecting) || !Array.isArray(h) || !Array.isArray(sc) || !Array.isArray(sw?.switches)) {
    if (error.hidden) error.textContent = "Не удалось обновить панель. Данные могут быть устаревшими. Повторяем автоматически.";
    error.hidden = false;
    $("#status").textContent = "Нет обновлений";
    $("#status").title = "";
    $("#status").className = "pill statuspill warn";
    return;
  }
  error.hidden = true;
  hosts = h;
  if (dlgIp && !hosts.some(x => x.ip === dlgIp)) {
    $("#dlg").close();
    dlgIp = null;
    toast("Сервер больше недоступен", true);
  }
  scans = sc;
  if (collecting.length && !st.collecting.length) refreshEnergy();
  collecting = st.collecting || []; defaultCreds = !!st.default_creds;
  swPolling = st.polling_switches || [];
  switches = (sw && sw.switches) || []; swDefaults = (sw && sw.defaults) || {};
  sensorPolling = st.polling_sensors || [];
  const sensorsLoaded = Array.isArray(sn?.sensors);
  if (sensorsLoaded) {
    sensors = sn.sensors;
    sensorDefaults = sn.defaults || {};
  }
  upsPolling = st.polling_ups || [];
  const upsLoaded = Array.isArray(power?.ups);
  if (upsLoaded) {
    upsList = power.ups;
    upsDefaults = power.defaults || {};
  }
  render();
  if (admin) {
    renderOverview();
    renderClimate(sensorsLoaded);
    renderUps(upsLoaded);
    renderSwitches();
    renderHistory();
  }
  renderRacks();
  renderDlg();
  const r = st.running;
  ["#scanBtn", "#ovScanBtn"].forEach(id => { const b = $(id); if (b) b.disabled = !!r; });
  const nextEvents = [st.next_run, st.next_collect].filter(Boolean);
  const nextAt = nextEvents.length ? Math.min(...nextEvents) : null;
  $("#status").textContent = r
    ? `Идёт скан ${r.count} адресов (${Math.round(st.now - r.started)} с)…`
    : (nextAt ? `Следующий опрос: ${fmt(nextAt)}` : "Скан только вручную");
  $("#status").title = [
    ["Скан сетей", st.interval_minutes, st.next_run],
    ["Опрос серверов", st.collect_interval_minutes, st.next_collect],
    ["Опрос коммутаторов", st.switch_interval_minutes ?? swDefaults.interval_minutes, st.next_switch_poll],
    ["Опрос датчиков", st.sensor_interval_minutes ?? sensorDefaults.interval_minutes, st.next_sensor_poll],
    ["Опрос ИБП", st.ups_interval_minutes ?? upsDefaults.interval_minutes, st.next_ups_poll]
  ].filter(([, minutes]) => minutes != null).map(([label, minutes, next]) =>
    `${label}: ${minutes > 0 ? `каждые ${minutes} мин` : "только вручную"}${next ? ` · ${fmt(next)}` : ""}`
  ).join("\n");
  $("#status").className = "pill statuspill" + (r ? " busy" : "");
  if (st.networks && st.networks.length) $("#targets").placeholder = "Пусто — сети из конфига: " + st.networks.join(" ");
  if (wasRunning && !r) toast("Скан завершён.");
  wasRunning = !!r;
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
  const okLabel = { reset: "Перезагрузить", off: "Выключить", hard_off: "Снять питание" }[action] || "Подтвердить";
  if (ask && !(await askConfirm(ask, okLabel))) return;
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
  document.querySelectorAll(".tabs button").forEach(b => {
    const adminTab = b.dataset.adminTab === "1";
    if (adminTab) b.hidden = !me.admin;
    if (["tabInfo", "tabNet", "tabAccess"].includes(b.dataset.tab)) b.disabled = false;
    else b.disabled = !canVm || (adminTab && !me.admin);
  });
  if ((!canVm || (!me.admin && curTab === "aiBox")) && ["isoBox", "aiBox"].includes(curTab)) showTab("tabInfo");
  const vendor = vendorOf(h), model = modelOf(h);
  $("#dlgTitle").textContent = h.name || ("BMC " + h.ip);
  const sub = [];
  if (vendor || model) sub.push([vendor, model && model !== vendor ? (model.startsWith(vendor || "\0") ? model.slice(vendor.length).trim() : model) : model].filter(Boolean).join(" "));
  sub.push("BMC " + h.ip);
  if (h.rack) sub.push("Стойка: " + h.rack);
  $("#dlgSub").textContent = sub.join(" · ");
  syncCtlUI(h);
  let html = "";
  if (h.info_error) html += `<div class="bad" style="margin-bottom:8px">${esc(h.info_error)}</div>`;
  if (collecting.includes(dlgIp)) html += '<div class="muted" style="margin-bottom:8px"><span class="spin"></span>Собираю данные…</div>';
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
  } else if (!h.info_error) {
    html += '<div class="ov-empty muted">Данные о сервере ещё не собраны. Укажите логин и пароль BMC на вкладке «Доступ» и нажмите «Сохранить и собрать данные».</div>';
  }
  const usage = energy?.by_host[h.ip];
  const since = usage?.since ? `Учёт с ${fmt(usage.since)} · ` : "";
  html += `<section class="host-energy">
    <h3>Электроэнергия</h3>
    <div class="panel-sub">${usage ? `${since}месяц — 30 дней` : "Нет данных о расходе электроэнергии."}</div>
    ${usage ? `<dl class="energy-grid">${energyMetrics(usage)}</dl>` : ""}
  </section>`;
  setHtml($("#dlgInfo"), html);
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
  const srcLabel = s => s === "ipmi" ? "System LAN / IPMI" : s === "redfish" ? "Redfish" : s === "arp" ? "ARP" : s;
  const hostMacs = addrs.filter(a => a.role === "host" && a.mac);
  if (hostMacs.length) parts.push(`<div class="netline"><span class="label">MAC хоста:</span>${hostMacs.map(a => `<span class="chip mono">${esc(a.mac)} <span class="muted">${esc(srcLabel(a.source))}</span></span>`).join("")}</div>`);
  else if (h.host_ip || h.has_creds || defaultCreds) parts.push('<div class="netline"><span class="warn">MAC хоста ещё не определён — нажмите «Определить MAC».</span></div>');
  const bmcMac = addrs.filter(a => a.role === "bmc" && a.mac);
  if (bmcMac.length) parts.push(`<div class="netline"><span class="label">MAC BMC:</span>${bmcMac.map(a => `<span class="chip mono">${esc(a.mac)}</span>`).join("")}</div>`);
  if (links.length) parts.push(`<div class="netline"><span class="label">Порты коммутаторов:</span>${links.slice(0, 8).map(l => `<span class="chip">${esc(l.switch_name || l.switch_ip)} / ${esc(l.port_name)}${l.vlan ? ` <span class="muted">VLAN ${l.vlan}</span>` : ""}${l.addr_role === "host" ? "" : " (BMC)"}${l.is_uplink ? ' <span class="warn">магистраль</span>' : ""}</span>`).join("")}</div>`);
  if (!parts.length) parts.push('<div class="net-empty">MAC-адреса и привязка к портам ещё не определены. Нажмите «Определить MAC» или «Собрать данные».</div>');
  setHtml($("#netDetails"), parts.join(""));
}
let curTab = "tabInfo";
function selectTab(button, panel, selected) {
  button.id = "tab-" + panel.id;
  button.setAttribute("role", "tab");
  button.setAttribute("aria-controls", panel.id);
  button.setAttribute("aria-selected", String(selected));
  button.tabIndex = selected ? 0 : -1;
  button.classList.toggle("on", selected);
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("aria-labelledby", button.id);
  panel.hidden = !selected;
}
function tabKeys(event) {
  const tabs = [...event.currentTarget.querySelectorAll("button:not(:disabled)")];
  const i = tabs.indexOf(event.target);
  if (i < 0) return;
  const next = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length,
    Home: 0, End: tabs.length - 1 }[event.key];
  if (next === undefined) return;
  event.preventDefault();
  tabs[next].click();
  tabs[next].focus();
}
function showTab(id) {
  if (id === "aiBox" && !me.admin) id = "tabInfo";
  curTab = id;
  document.querySelectorAll(".tabs button").forEach(b => selectTab(b, $("#" + b.dataset.tab), b.dataset.tab === id));
  $("#dlg").scrollTop = 0;
}
document.querySelector(".tabs").addEventListener("keydown", tabKeys);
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
function showConsole(r) {
  const m = $("#conMsg");
  if (!r || !r.ok) { m.innerHTML = r ? `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>` : ""; return; }
  m.innerHTML = `Консоль открыта: <a href="${esc(r.url)}" target="_blank" rel="noopener">открыть в новой вкладке</a><br>
    <span class="muted">Сессия закроется после ${esc(r.idle_minutes)} мин простоя или при закрытии вкладки консоли.</span>`;
}
$("#conOpen").onclick = async () => {
  $("#conMsg").textContent = "Вхожу в BMC и открываю консоль…";
  const r = await api("/api/console", { ip: dlgIp, action: "open" });
  showConsole(r);
  if (r.ok && r.url) window.open(r.url, "_blank", "noopener");
};
function openDlg(ip) {
  const h = hosts.find(x => x.ip === ip); if (!h) return;
  dlgIp = ip;
  $("#dlgUser").value = me.admin ? (h.bmc_user || "") : "";
  $("#dlgPass").value = "";
  $("#dlgPass").placeholder = h.has_creds ? "сохранён — оставьте пустым" : (defaultCreds ? "пусто — стандартный" : "пароль");
  $("#dlgMsg").textContent = "";
  $("#dlgCollectMsg").textContent = "";
  $("#ctlMsg").textContent = ""; uidState = undefined; ctlBusy = false;
  $("#dlgName").value = h.name || ""; $("#dlgNote").value = h.note || ""; $("#dlgRack").value = h.rack || "";
  $("#metaStatus").textContent = "";
  $("#vmStatus").textContent = ""; $("#isoUrl").value = ""; $("#isoBoot").checked = false;
  $("#aiMsg").innerHTML = ""; $("#aiPass").value = ""; $("#aiConfirm").checked = false; aiRestore();
  fillHostNet(h); $("#hnStatus").innerHTML = "";
  showTunnel(null); api("/api/tunnel", { ip, action: "status" }).then(r => { if (dlgIp === ip && r.open) showTunnel(r); });
  $("#conMsg").textContent = "";
  showTab("tabInfo"); loadIso(); renderDlg(); $("#dlg").showModal();
  loadUid(ip);
}
async function saveCreds() {
  if (!me.admin) return true;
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
  const library = await api("/api/iso").catch(() => null);
  if (typeof library?.enabled !== "boolean") {
    $("#isoMsg").textContent = "Не удалось загрузить библиотеку. Обновите страницу.";
    return;
  }
  isoLib = library;
  $("#isoPanel").hidden = !isoLib.enabled;
  const nav = $("#navIso"); if (nav) nav.hidden = !isoLib.enabled;
  if (!isoLib.enabled && !$("#pageIso").hidden) setPage("servers");
  $("#isoRows").innerHTML = (isoLib.files || []).length ? isoLib.files.map(f => `<tr>
    <td class="mono">${esc(f.name)}</td><td>${mb(f.size)}</td>
    <td class="wrapc"><div class="row" style="flex-wrap:nowrap"><input class="urlin mono" aria-label="Ссылка на ${esc(f.name)}" readonly value="${esc(f.url)}"><button class="ghost sm cpy">Копировать</button></div></td>
    <td><button class="del isodel" data-name="${esc(f.name)}" aria-label="Удалить образ ${esc(f.name)}" title="Удалить образ">✕</button></td></tr>`).join("")
    : '<tr><td colspan="4" class="muted empty-cell">Образов нет — загрузите ISO.</td></tr>';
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
$("#dlgCollect").onclick = async () => {
  const ip = dlgIp;
  if (!ip) return;
  const msg = $("#dlgCollectMsg");
  msg.textContent = "Собираю данные…";
  const r = await api("/api/collect", { ip });
  if (dlgIp !== ip) return;
  msg.textContent = r.message || r.error || (r.ok ? "Сбор запущен" : "");
  if (r.ok) { refresh(); setTimeout(() => { if (dlgIp === ip) refresh(); }, 2500); }
};
$("#pwrOn").onclick = () => powerCall("on");
$("#pwrReset").onclick = () => powerCall("reset");
$("#pwrOff").onclick = () => powerCall("off");
$("#pwrHardOff").onclick = () => powerCall("hard_off");
$("#uidOn").onclick = () => uidCall("on");
$("#uidOff").onclick = () => uidCall("off");
$("#metaSave").onclick = async () => {
  if (!dlgIp) return;
  const msg = $("#metaStatus");
  const name = $("#dlgName").value.trim(), note = $("#dlgNote").value.trim(), rack = $("#dlgRack").value.trim();
  msg.textContent = "Сохранение…";
  const r = await api("/api/note", { ip: dlgIp, name, note, rack });
  if (!r.ok) { msg.innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`; return; }
  const h = hosts.find(x => x.ip === dlgIp); if (h) { h.name = name; h.note = note; h.rack = rack; }
  await refresh();
  msg.textContent = "Сохранено";
  toast(`Сохранено: ${name || dlgIp}`);
};
$("#dlgClose").onclick = () => $("#dlg").close();
$("#dlg").addEventListener("close", () => { dlgIp = null; $("#dlgPass").value = ""; uidState = undefined; ctlBusy = false; });
$("#collectAllBtn").onclick = () => collectAll();

$("#rows").addEventListener("click", async e => {
  const del = e.target.closest(".del");
  if (del) {
    e.stopPropagation();
    if (!await askConfirm(`Удалить сервер ${del.dataset.ip} из списка?`, "Удалить")) return;
    const result = await api("/api/delete", { ip: del.dataset.ip }).catch(() => null);
    if (!result?.ok) { toast(result?.message || "Не удалось удалить сервер", true); return; }
    toast("Сервер удалён"); refresh();
    return;
  }
  if (e.target.closest("a")) return;
  const open = e.target.closest(".bmcbtn");
  const row = e.target.closest("tr[data-ip]");
  if (open) openDlg(open.dataset.ip);
  else if (row) openDlg(row.dataset.ip);
});
$("#scanBtn").onclick = () => { const t = $("#targets").value.trim(); scanNow(t || null); };
document.querySelectorAll("th[data-k]").forEach(th => th.onclick = e => {
  const k = e.target.id === "rackSort" ? "rack" : th.dataset.k;
  sortDir = sortKey === k ? -sortDir : 1; sortKey = k; render();
});
$("#exportBtn").onclick = async () => {
  const cols = ["ip", "name", "rack", "note", "mac", "host_ip", "vendor", "product", "online", "last_seen"];
  const csv = [cols.join(",")].concat(hosts.map(h =>
    cols.map(c => `"${String(c === "last_seen" ? fmt(h[c]) : h[c] ?? "").replace(/"/g, '""')}"`).join(","))).join("\n");
  try { await navigator.clipboard.writeText(csv); toast("CSV скопирован в буфер обмена."); }
  catch { toast("Не удалось скопировать: используйте GET /api/hosts", true); }
};
// --- устройства SNMP на обзоре ---
const sensorName = s => s.name || s.sys_name || s.ip;
const upsName = u => u.name || u.model || u.sys_name || u.ip;
const deviceNumber = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 3 });
const reading = (value, unit) => Number.isFinite(value) ? `${deviceNumber.format(value)} ${unit}`.trim() : "—";
function deviceFooter(s, key, label, busy) {
  const last = s.last_seen
    ? `${s.last_error ? "Последние успешные показания" : "Обновлено"}: ${fmtShort(s.last_seen)}`
    : s.last_error ? "Нет успешных опросов" : "Не опрашивался";
  return `${s.last_error ? `<div class="bad device-error" title="${esc(s.last_error)}">Ошибка: ${esc(s.last_error)}</div>` : ""}
    <footer>
      <div class="muted">${busy ? '<span class="spin"></span>Опрос… · ' : ""}${last}</div>
      <div class="row" data-${key}="${s.id}">
        <button class="ghost sm" data-action="poll" aria-label="Опросить ${esc(label)}" ${busy ? "disabled" : ""}>Опросить</button>
        <button class="ghost sm" data-action="edit" aria-label="Изменить ${esc(label)}">Изменить</button>
        <button class="del" data-action="delete" aria-label="Удалить ${esc(label)}" title="Удалить ${esc(label)}">✕</button>
      </div>
    </footer>`;
}
function setDeviceCards(cards, key, html) {
  const active = document.activeElement;
  const id = active?.closest(`[data-${key}]`)?.dataset[key];
  setHtml(cards, html);
  if (id && !active.isConnected) {
    const target = cards.querySelector(`[data-${key}="${id}"] [data-action="${active.dataset.action}"]:enabled`);
    (target || $(`#${key}AddBtn`)).focus({ preventScroll: true });
  }
}
function deviceHeader(device, name, model, extra) {
  const identity = [device.location, name !== device.ip && device.ip, extra].filter(Boolean).join(" · ");
  const details = [identity, model].filter(Boolean).join(" · ");
  return `<header>
    <h4 class="clip" title="${esc(name)}">${esc(name)}</h4>
    <div class="muted device-meta" title="${esc(details)}">
      ${identity ? `<span>${esc(identity)}</span>` : ""}
      ${model ? line(identity ? `· ${model}` : model, "", details) : ""}
    </div>
  </header>`;
}
function sensorCard(s) {
  const busy = sensorPolling.includes(s.id);
  const name = sensorName(s);
  const voltage = Number.isFinite(s.voltage) && s.voltage > 0 ? reading(s.voltage, "В") : "";
  return `<article class="climate-card">
    ${deviceHeader(s, name, s.model, voltage)}
    <dl class="energy-grid">
      <div><dt>Температура</dt><dd>${reading(s.temperature, "°C")}</dd></div>
      <div><dt>Влажность</dt><dd>${reading(s.humidity, "%")}</dd></div>
    </dl>
    ${deviceFooter(s, "sensor", `датчик ${name}`, busy)}
  </article>`;
}
function renderClimate(loaded) {
  const minutes = sensorDefaults.interval_minutes;
  $("#sensorSchedule").textContent = minutes == null ? "" :
    minutes > 0 ? ` · автоопрос каждые ${minutes} мин` : " · опрос только вручную";
  $("#sensorPollAll").disabled = !sensors.length || sensorPolling.length > 0;
  const msg = $("#climateMsg");
  const note = !loaded ? "Не удалось обновить данные датчиков. Повторяем автоматически." :
    sensors.length ? "" : "Датчиков пока нет. Добавьте датчик температуры и влажности (например, SNR ERD-2.3), чтобы видеть показания здесь.";
  if (msg.textContent !== note) msg.textContent = note;
  setDeviceCards($("#climateCards"), "sensor", sensors.map(sensorCard).join(""));
}
const upsSources = new Map(Object.entries({
  normal: "норма", battery: "батарея", bypass: "байпас", maintenance_bypass: "сервисный байпас",
  booster: "ступенчатая стабилизация", reducer: "ступенчатая стабилизация",
  parallel_capacity: "параллельная работа", parallel_redundant: "параллельная работа",
  high_efficiency: "эко-режим", other: "другое"
}));
function upsRuntime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const minutes = Math.floor(seconds / 60);
  if (seconds > 0 && !minutes) return "менее минуты";
  return minutes < 60 ? `${minutes} мин` : `${Math.floor(minutes / 60)} ч ${String(minutes % 60).padStart(2, "0")} мин`;
}
function joinReadings(...parts) {
  return parts.filter(part => part !== "—").join(" · ") || "—";
}
function upsCard(u) {
  const name = upsName(u);
  const model = [name !== u.model && u.model, u.firmware && `ПО ${u.firmware}`].filter(Boolean).join(" · ");
  const apparent = Number.isFinite(u.load_va) && u.load_va >= 1000 ? reading(u.load_va / 1000, "кВА") : reading(u.load_va, "ВА");
  const warning = ["battery", "bypass", "maintenance_bypass"].includes(u.output_source);
  const voltage = Number.isFinite(u.input_voltage) || Number.isFinite(u.output_voltage)
    ? `${reading(u.input_voltage, "")} / ${reading(u.output_voltage, "")} В` : "—";
  return `<article class="ups-card">
    ${deviceHeader(u, name, model)}
    <div><div class="muted">Активная нагрузка</div><div class="ups-load">${reading(u.load_kw, "кВт")}</div>
      ${u.load_estimated && Number.isFinite(u.load_kw) ? '<div class="muted">оценка по % и номиналу</div>' : ""}</div>
    <dl class="ups-details">
      <div><dt>Нагрузка</dt><dd>${joinReadings(reading(u.load_percent, "%"), apparent)}</dd></div>
      <div><dt>Батарея</dt><dd>${joinReadings(reading(u.battery_capacity, "%"), upsRuntime(u.battery_runtime))}</dd></div>
      <div><dt>Вход / выход</dt><dd>${joinReadings(voltage, reading(u.output_frequency, "Гц"))}</dd></div>
      <div><dt>Источник</dt><dd${warning ? ' class="warn"' : ""}>${upsSources.get(u.output_source) || "—"}</dd></div>
    </dl>
    ${deviceFooter(u, "ups", `ИБП ${name}`, upsPolling.includes(u.id))}
  </article>`;
}
function renderUps(loaded) {
  const minutes = upsDefaults.interval_minutes;
  $("#upsSchedule").textContent = minutes == null ? "" : minutes === 1 ? " · автоопрос каждую минуту" :
    minutes > 0 ? ` · автоопрос каждые ${minutes} мин` : " · опрос только вручную";
  $("#upsPollAll").disabled = !upsList.length || upsPolling.length > 0;
  const msg = $("#upsNote");
  const note = !loaded ? "Не удалось обновить данные ИБП. Повторяем автоматически." :
    upsList.length ? "" : "ИБП пока нет. Добавьте ИБП Eaton (например, 9SX 6000i), чтобы видеть нагрузку в кВт и состояние батареи.";
  if (msg.textContent !== note) msg.textContent = note;
  setDeviceCards($("#upsCards"), "ups", upsList.map(upsCard).join(""));
}
function openSensor(s = null) {
  sensorEditor = { id: s?.id };
  openDevice("sensor", "датчик", s, (s ?? sensorDefaults).snmp_version === "2c" ? "2c" : "1");
}
function openUps(u = null) {
  upsEditor = { id: u?.id };
  openDevice("ups", "ИБП", u, (u ?? upsDefaults).snmp_version === "1" ? "1" : "2c");
}
function openDevice(key, label, s, version) {
  const field = suffix => $(`#${key}${suffix}`);
  field("Title").textContent = `${s ? "Изменить" : "Добавить"} ${label}`;
  field("Save").textContent = s ? "Сохранить" : "Добавить";
  field("Save").disabled = false;
  field("Msg").textContent = "";
  field("Ip").value = s?.ip || "";
  field("Name").value = s?.name || "";
  field("Loc").value = s?.location || "";
  field("Ver").value = version;
  field("Comm").value = "";
  field("Comm").placeholder = s ? "" : "public";
  field("Hint").textContent = s ? "Пусто — оставить прежнее значение community." :
    "Пусто — используется значение по умолчанию из конфига.";
  field("Dlg").showModal();
  field("Ip").focus();
}
function bindDevice({ key, label, path, cards, list, editor, open, name }) {
  const field = suffix => $(`#${key}${suffix}`);
  const post = (action, body) => api(path + action, body)
    .catch(() => ({ ok: false, message: "Нет связи с сервером." }));
  async function poll(body) {
    const r = await post("/poll", body);
    if (!r.ok) toast(r.message || "Не удалось запустить опрос.", true);
    await refresh();
  }
  const dlg = field("Dlg");
  field("AddBtn").onclick = () => open();
  field("Close").onclick = field("Cancel").onclick = () => dlg.close();
  dlg.addEventListener("close", () => { field("Comm").value = ""; });
  field("PollAll").onclick = () => poll({ all: true });
  field("Form").onsubmit = async e => {
    e.preventDefault();
    const session = editor();
    const editing = session.id != null;
    const body = {
      ip: field("Ip").value.trim(), name: field("Name").value.trim(), location: field("Loc").value.trim(),
      snmp_version: field("Ver").value, community: field("Comm").value.trim()
    };
    if (editing) body.id = session.id;
    field("Save").disabled = true;
    field("Msg").textContent = "";
    const r = await post(editing ? "/update" : "", body);
    const current = session === editor() && dlg.open;
    if (!r.ok) {
      const error = r.message || `Не удалось сохранить ${label}.`;
      if (current) {
        field("Msg").textContent = error;
        field("Save").disabled = false;
      } else toast(error, true);
      return;
    }
    if (current) dlg.close();
    toast(r.message || "Настройки сохранены.");
    await refresh();
    const id = session.id ?? r.id;
    if (id != null) await poll({ id });
  };
  cards.addEventListener("click", async e => {
    const button = e.target.closest("button[data-action]");
    if (!button) return;
    const id = +button.closest(`[data-${key}]`).dataset[key];
    const device = list().find(s => s.id === id);
    if (!device) return;
    const action = button.dataset.action;
    if (action === "edit") return open(device);
    if (action === "poll") return poll({ id });
    if (action !== "delete" || !await askConfirm(`Удалить ${label} «${name(device)}»?`, "Удалить")) return;
    const r = await post("/delete", { id });
    toast(r.message || (r.ok ? "Устройство удалено." : `Не удалось удалить ${label}.`), !r.ok);
    await refresh();
  });
}
bindDevice({
  key: "sensor", label: "датчик", path: "/api/sensors", cards: $("#climateCards"),
  list: () => sensors, editor: () => sensorEditor, open: openSensor, name: sensorName
});
bindDevice({
  key: "ups", label: "ИБП", path: "/api/ups", cards: $("#upsCards"),
  list: () => upsList, editor: () => upsEditor, open: openUps, name: upsName
});

// --- коммутаторы ---
const fmtBytes = n => { n = +n || 0; const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const swLocation = s => (s.location || "").trim();
$("#swLocFilter").addEventListener("change", renderSwitches);
$("#swGroupLoc").addEventListener("change", renderSwitches);
function renderSwitches() {
  const badge = $("#swNavCount");
  badge.textContent = switches.length ? switches.length : "";
  badge.hidden = !switches.length;
  const minutes = swDefaults.interval_minutes;
  $("#swSchedule").textContent = minutes == null ? "" :
    minutes > 0 ? ` · автоопрос каждые ${minutes} мин` : " · автоопрос выключен";
  const groups = new Map();
  for (const sw of switches) {
    const loc = swLocation(sw);
    if (!groups.has(loc)) groups.set(loc, []);
    groups.get(loc).push(sw);
  }
  const filter = $("#swLocFilter"), selected = filter.value;
  // Пустое значение — все локации, префикс без имени — коммутаторы без локации.
  const selectedLoc = selected.slice(1);
  const locations = [...groups.keys()].filter(Boolean).sort((a, b) => a.localeCompare(b, "ru"));
  const grouped = $("#swGroupLoc").checked && locations.length > 0;
  if (groups.has("")) locations.push("");
  // Сохраняем выбранный фильтр, даже если последний коммутатор перенесли.
  if (selected && !groups.has(selectedLoc)) locations.push(selectedLoc);
  setHtml(filter, '<option value="">Все локации</option>' +
    locations.map(loc => `<option value=":${esc(loc)}">${esc(loc || "Без локации")}</option>`).join(""));
  filter.value = selected;
  const rowHtml = s => {
    const busy = swPolling.includes(s.id);
    const name = s.name || s.sys_name || s.ip;
    const loc = swLocation(s);
    const locationLabel = loc && !grouped ? ` <span class="sub sw-location" title="${esc(loc)}">· ${esc(loc)}</span>` : "";
    const model = s.model || "";
    const modelShort = s.vendor && model.toLowerCase().startsWith(s.vendor.toLowerCase())
      ? model.slice(s.vendor.length).trim() : model;
    return `<tr>
      <td><div class="sw-name">${esc(name)}${locationLabel}</div><div class="mono sub">${esc(s.ip)} · SNMP ${esc(s.snmp_version)}</div></td>
      <td class="wrapc">${s.vendor || model ? `<div>${esc(s.vendor || "")} <b>${esc(modelShort)}</b></div><div class="sub">${esc(s.os_version || "")}</div>` : '<span class="muted">—</span>'}</td>
      <td>${s.last_seen ? `<b>${s.ports_up}</b> / ${s.ports_total}${s.uplinks ? `<div class="sub">магистралей: ${s.uplinks}</div>` : ""}` : '<span class="muted">—</span>'}</td>
      <td>${s.last_seen ? s.mac_count : '<span class="muted">—</span>'}</td>
      <td class="wrapc sw-status">${busy ? '<span class="spin"></span>опрос…' : s.last_error ? `<span class="bad" title="${esc(s.last_error)}">⚠ ${esc(s.last_error).slice(0, 80)}</span>` : s.last_seen ? esc(ago(s.last_seen)) : '<span class="muted">не опрашивался</span>'}</td>
      <td><div class="row">
        <button class="ghost sm swPorts" data-id="${s.id}">Порты</button>
        <button class="ghost sm swPoll" data-id="${s.id}" ${busy ? "disabled" : ""}>Опросить</button>
        <button class="ghost sm swEdit" data-id="${s.id}">Изменить</button>
        <button class="del swDel" data-id="${s.id}" title="Удалить коммутатор">${swArmed === s.id ? "удалить?" : "✕"}</button>
      </div></td>
    </tr>`;
  };
  const visible = selected ? groups.get(selectedLoc) || [] : switches;
  let html;
  if (!visible.length) {
    html = `<tr><td colspan="6" class="muted empty-cell">${selected ? "Нет коммутаторов в выбранной локации." : "Коммутаторов пока нет — нажмите «Добавить коммутатор»."}</td></tr>`;
  } else if (grouped) {
    html = (selected ? [selectedLoc] : locations).map(loc => {
      const members = groups.get(loc);
      return `<tr class="loc-head"><td colspan="6"><b>${esc(loc || "Без локации")}</b> <span class="muted">· коммутаторов: ${members.length}</span></td></tr>` +
        members.map(rowHtml).join("");
    }).join("");
  } else html = visible.map(rowHtml).join("");
  setHtml($("#swRows"), html);
}
function syncSwVer() {
  const v3 = $("#swVer").value === "3";
  $("#swV2Box").hidden = v3;
  $("#swV3Box").hidden = !v3;
}
$("#swVer").onchange = syncSwVer;
function clearSwSecrets() {
  $("#swComm").value = $("#swAuthPass").value = $("#swPrivPass").value = "";
}
function openSwAdd(sw = null) {
  swForm = { id: sw?.id ?? null };
  $("#swAdd").disabled = false;
  const settings = sw || swDefaults;
  $("#swAddTitle").textContent = sw ? "Изменить коммутатор" : "Добавить коммутатор";
  $("#swAdd").textContent = sw ? "Сохранить" : "Добавить";
  $("#swAddMsg").textContent = "";
  clearSwSecrets();
  $("#swIp").value = sw?.ip || "";
  $("#swName").value = sw?.name || "";
  $("#swLoc").value = sw?.location || "";
  $("#swUser").value = sw?.snmp_user || "";
  $("#swUser").placeholder = swDefaults.snmp_user || "";
  $("#swComm").placeholder = sw || swDefaults.community ? "" : "public";
  $("#swCommHint").textContent = sw ? "Пусто — оставить прежнее значение community." :
    "Пусто — используется значение по умолчанию из конфига.";
  $("#swPassHint").hidden = !sw;
  $("#swVer").value = String(settings.snmp_version).replace(/^v/i, "") === "3" ? "3" : "2c";
  $("#swAuthProto").value = (settings.snmp_auth_proto || "SHA").toUpperCase();
  $("#swPrivProto").value = (settings.snmp_priv_proto || "AES").toUpperCase();
  if (!$("#swAuthProto").value) $("#swAuthProto").value = "SHA";
  if (!$("#swPrivProto").value) $("#swPrivProto").value = "AES";
  syncSwVer();
  $("#swAddDlg").showModal();
}
$("#swAddBtn").onclick = () => openSwAdd();
const closeSwAdd = () => $("#swAddDlg").close();
$("#swAddClose").onclick = closeSwAdd;
$("#swAddCancel").onclick = closeSwAdd;
$("#swAddDlg").addEventListener("close", clearSwSecrets);
$("#swAdd").onclick = async () => {
  const v = id => $(id).value.trim();
  const msg = $("#swAddMsg");
  if (!v("#swIp")) { msg.innerHTML = '<span class="bad">Укажите IP-адрес коммутатора.</span>'; return; }
  const body = { ip: v("#swIp"), name: v("#swName"), location: v("#swLoc"), snmp_version: $("#swVer").value,
    community: v("#swComm"), snmp_user: v("#swUser"),
    snmp_auth_proto: $("#swAuthProto").value, snmp_priv_proto: $("#swPrivProto").value,
    snmp_auth_pass: v("#swAuthPass"), snmp_priv_pass: v("#swPrivPass") };
  const form = swForm;
  const editing = form.id !== null;
  if (editing) body.id = form.id;
  msg.textContent = editing ? "Сохраняю…" : "Добавляю…";
  $("#swAdd").disabled = true;
  const r = await api(editing ? "/api/switches/update" : "/api/switches", body)
    .catch(() => ({ ok: false, message: "Нет связи с сервером." }));
  if (form !== swForm || !$("#swAddDlg").open) {
    if (r.ok) refresh();
    return;
  }
  $("#swAdd").disabled = false;
  if (!r.ok) { msg.innerHTML = `<span class="bad">${esc(r.message || r.error || "Ошибка")}</span>`; return; }
  $("#swMsg").textContent = r.message || (editing ? "Коммутатор изменён" : "Коммутатор добавлен");
  $("#swAddDlg").close();
  refresh();
};
$("#swPollAll").onclick = async () => {
  const r = await api("/api/switches/poll", { all: true });
  $("#swMsg").textContent = r.message || r.error || ""; refresh();
};
$("#swRows").addEventListener("click", async e => {
  const edit = e.target.closest(".swEdit");
  if (edit) {
    const sw = switches.find(s => s.id === +edit.dataset.id);
    if (sw) openSwAdd(sw);
    return;
  }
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
    <div class="sw-tabs" role="tablist" aria-label="Данные коммутатора">
      <button data-swtab="ports" class="on">Порты · ${ports.length}</button>
      <button data-swtab="fdb">MAC-таблица · ${s.mac_count ?? fdb.length}</button>
    </div>
    <div id="swPanePorts" class="sw-pane">
      <div class="sw-scroll" tabindex="0" role="region" aria-label="Таблица портов">
        <table class="sw-table">
          <thead><tr><th>Порт</th><th>Линк</th><th style="text-align:right">Скорость</th><th style="text-align:right">MAC на порту</th><th style="text-align:right">Трафик вход / выход, всего</th><th style="text-align:right">Ошибки вход / выход</th></tr></thead>
          <tbody>${portRows || '<tr><td colspan="6"><div class="sw-empty">Нет портов (коммутатор ещё не опрашивался).</div></td></tr>'}</tbody>
        </table>
      </div>
    </div>
    <div id="swPaneFdb" class="sw-pane" hidden>
      <div class="sw-tools"><input type="text" id="swFdbQ" aria-label="Поиск по MAC, VLAN или порту" placeholder="Поиск: MAC, VLAN или порт…" autocomplete="off" spellcheck="false"></div>
      <div class="sw-scroll" tabindex="0" role="region" aria-label="MAC-таблица">
        <table class="sw-table">
          <thead><tr><th>MAC-адрес</th><th style="text-align:right">VLAN</th><th>Порт</th></tr></thead>
          <tbody id="swFdbRows">${fdbRows || '<tr><td colspan="3"><div class="sw-empty">MAC-таблица пуста.</div></td></tr>'}</tbody>
        </table>
      </div>
      ${fdb.length >= 500 ? '<div class="muted" style="font-size:11px;margin-top:6px">Показаны первые 500 записей.</div>' : ""}
    </div>`;
  const panes = { ports: $("#swPanePorts"), fdb: $("#swPaneFdb") };
  const buttons = $("#swDlgBody").querySelectorAll(".sw-tabs button");
  $(".sw-tabs").addEventListener("keydown", tabKeys);
  buttons.forEach(b => {
    selectTab(b, panes[b.dataset.swtab], b.dataset.swtab === "ports");
    b.onclick = () => buttons.forEach(x => selectTab(x, panes[x.dataset.swtab], x === b));
  });
  const fq = $("#swFdbQ");
  if (fq) fq.oninput = () => {
    const q = fq.value.trim().toLowerCase();
    const rows = $("#swFdbRows").querySelectorAll("tr:not(.fdb-nomatch)");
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
const PAGES = ["overview", "servers", "racks", "switches", "iso", "history", "users"];
const ADMIN_PAGES = ["overview", "switches", "iso", "history", "users"];
function setPage(page) {
  if (!PAGES.includes(page) || (!me.admin && ADMIN_PAGES.includes(page))) page = "servers";
  curPage = page;
  document.querySelectorAll(".navbtn").forEach(b => {
    const current = b.dataset.page === page;
    b.classList.toggle("on", current);
    if (current) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  PAGES.forEach(p => { const el = $("#page" + p[0].toUpperCase() + p.slice(1)); if (el) el.hidden = p !== page; });
  try { localStorage.setItem("ipmi_page", page); } catch { }
}
document.querySelectorAll(".navbtn").forEach(b => b.onclick = () => {
  setPage(b.dataset.page);
  if (b.dataset.page === "users" && me.admin) loadUsers();
});

document.querySelectorAll(".inline-msg, .panel-msg, .sw-msg, #ctlMsg, #aiMsg").forEach(el => el.setAttribute("role", "status"));
document.querySelectorAll(".table-wrap").forEach(el => el.tabIndex = 0);
function applyRoleUi() {
  document.querySelectorAll(".admin-only").forEach(el => { el.hidden = !me.admin; });
  document.querySelectorAll(".user-only").forEach(el => { el.hidden = !!me.admin; });
  if (!me.admin) {
    const u = $("#dlgUser"), p = $("#dlgPass");
    if (u) u.value = "";
    if (p) p.value = "";
  }
}

async function loadMe() {
  const r = await api("/api/me").catch(() => null);
  if (r && typeof r.username === "string") me = r;
  else me = { username: "", role: "user", admin: false };
}

async function boot() {
  await loadMe();
  applyRoleUi();
  try {
    const p = localStorage.getItem("ipmi_page");
    if (p && PAGES.includes(p)) setPage(p);
    else setPage(me.admin ? "overview" : "servers");
  } catch { setPage(me.admin ? "overview" : "servers"); }
  await refresh();
  refreshEnergy();
  if (me.admin) {
    refreshIsoLib();
    if (!$("#pageUsers").hidden) loadUsers();
  }
  if (curTab === "aiBox" && !me.admin) showTab("tabInfo");
  setInterval(refresh, 4000);
  setInterval(refreshEnergy, 60000);
}

// --- пользователи (только администратор) ---
const roleLabel = r => r === "admin" ? "Администратор" : "Пользователь";
function renderUsers() {
  const tbody = $("#userRows");
  if (!tbody) return;
  if (!users.length) {
    setHtml(tbody, '<tr><td colspan="5" class="muted empty-cell">Пользователей пока нет — нажмите «Добавить пользователя».</td></tr>');
    return;
  }
  setHtml(tbody, users.map(u => {
    const names = (u.servers || []).map(ip => {
      const h = hosts.find(x => x.ip === ip);
      return h ? `${h.name || ip} (${ip})` : ip;
    });
    const serverText = u.role === "admin" ? "Все серверы (администратор)" :
      (names.length ? names.join(", ") : "Серверы не назначены");
    return `<tr data-user-id="${u.id}">
      <td><b>${esc(u.username)}</b></td>
      <td><span class="pill ${u.role === "admin" ? "warn" : ""}">${esc(roleLabel(u.role))}</span></td>
      <td class="wrapc">${esc(serverText)}</td>
      <td>${esc(fmtShort(u.created))}</td>
      <td><div class="row host-actions">
        <button class="ghost sm" data-user-edit="${u.id}" title="Изменить">Изменить</button>
        <button class="del" data-user-del="${u.id}" aria-label="Удалить пользователя ${esc(u.username)}" title="Удалить">${icon("M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15m-8 4v7m4-7v7")}</button>
      </div></td>
    </tr>`;
  }).join(""));
}
async function loadUsers() {
  if (!me.admin) return;
  const r = await api("/api/users").catch(() => null);
  if (!r || !r.ok) {
    setHtml($("#userRows"), `<tr><td colspan="5" class="muted empty-cell">${esc(r?.error || r?.message || "Не удалось загрузить пользователей")}</td></tr>`);
    return;
  }
  users = r.users || [];
  $("#userNote").textContent = r.config_admin
    ? `Администратор из конфигурации панели: ${r.config_admin} (всегда имеет полный доступ, пароль задаётся в web.password).`
    : "Пароль панели не задан (web.password): панель работает в локальном открытом режиме.";
  renderUsers();
}
function renderUserServers(q = "") {
  const box = $("#userServers");
  if (!box) return;
  const needle = q.trim().toLowerCase();
  const rows = hosts.filter(h => !needle ||
    `${h.ip} ${h.name || ""} ${h.rack || ""} ${h.vendor || ""} ${h.product || ""}`.toLowerCase().includes(needle));
  if (!hosts.length) {
    setHtml(box, '<div class="muted">Серверов в базе пока нет; их можно назначить позже.</div>');
    return;
  }
  if (!rows.length) {
    setHtml(box, '<div class="muted">Серверы не найдены.</div>');
    return;
  }
  setHtml(box, rows.map(h => `<label class="check">
    <input type="checkbox" value="${esc(h.ip)}" ${userSelected.has(h.ip) ? "checked" : ""}>
    <span>${esc(h.name || h.ip)} <span class="muted mono">${esc(h.ip)}</span></span>
  </label>`).join(""));
}
function openUserDlg(id = null) {
  if (!me.admin) return;
  const u = id == null ? null : users.find(x => x.id === id);
  userEditId = u ? u.id : null;
  $("#userTitle").textContent = u ? `Пользователь ${u.username}` : "Добавить пользователя";
  $("#userLogin").value = u ? u.username : "";
  $("#userPass").value = "";
  $("#userPass").placeholder = u ? "оставьте пустым — не менять" : "минимум 8 символов";
  $("#userPassHint").textContent = u ? "Оставьте пустым, чтобы не менять пароль" : "Минимум 8 символов";
  $("#userRole").value = u ? u.role : "user";
  $("#userServerQ").value = "";
  $("#userMsg").textContent = "";
  userSelected = new Set(u ? (u.servers || []) : []);
  renderUserServers();
  $("#userDlg").showModal();
  $("#userLogin").focus();
}
$("#userAddBtn").onclick = () => openUserDlg(null);
$("#userClose").onclick = () => $("#userDlg").close();
$("#userCancel").onclick = () => $("#userDlg").close();
$("#userServers").addEventListener("change", e => {
  const cb = e.target.closest("input[type=checkbox]");
  if (!cb) return;
  if (cb.checked) userSelected.add(cb.value);
  else userSelected.delete(cb.value);
});
$("#userServerQ").addEventListener("input", e => renderUserServers(e.target.value));
$("#userRows").addEventListener("click", async e => {
  const edit = e.target.closest("[data-user-edit]");
  if (edit) { openUserDlg(+edit.dataset.userEdit); return; }
  const del = e.target.closest("[data-user-del]");
  if (!del) return;
  const u = users.find(x => x.id === +del.dataset.userDel);
  if (!u) return;
  if (!await askConfirm(`Удалить пользователя ${u.username}?`, "Удалить")) return;
  const r = await api("/api/users/delete", { id: u.id });
  if (!r.ok) { toast(r.message || r.error || "Не удалось удалить пользователя", true); return; }
  toast("Пользователь удалён");
  await loadUsers();
});
$("#userForm").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#userMsg");
  msg.textContent = "";
  const username = $("#userLogin").value.trim();
  const password = $("#userPass").value;
  const role = $("#userRole").value;
  const servers = [...userSelected];
  if (!username) { msg.textContent = "Укажите логин"; return; }
  if (!userEditId && password.length < 8) { msg.textContent = "Пароль: минимум 8 символов"; return; }
  const body = { username, password, role, servers };
  let r;
  if (userEditId == null) r = await api("/api/users", body);
  else r = await api("/api/users/update", { id: userEditId, ...body });
  if (!r.ok) { msg.textContent = r.message || r.error || "Ошибка"; return; }
  $("#userDlg").close();
  toast(userEditId == null ? "Пользователь создан" : "Пользователь сохранён");
  await loadUsers();
});

boot();
