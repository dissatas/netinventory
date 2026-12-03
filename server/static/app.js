"use strict";
const $ = (s, el = document) => el.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (url, opt = {}) => {
  const r = await fetch(url, { credentials: "same-origin", ...opt });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const fmtDate = (s) => (s ? new Date(s).toLocaleString("th-TH", { dateStyle: "short", timeStyle: "short" }) : "-");
const ago = (s) => {
  if (!s) return "-";
  const m = (Date.now() - new Date(s)) / 60000;
  if (m < 1) return "เมื่อสักครู่";
  if (m < 60) return `${Math.floor(m)} นาทีที่แล้ว`;
  if (m < 1440) return `${Math.floor(m / 60)} ชม.ที่แล้ว`;
  return `${Math.floor(m / 1440)} วันที่แล้ว`;
};
const gb = (v) => (v == null ? "-" : `${Math.round(v * 10) / 10} GB`);
const badges = (flags) =>
  flags.length ? flags.map((f) => `<span class="badge b-${f.level}">${esc(f.text)}</span>`).join("") : `<span class="badge b-ok">ปกติ</span>`;

/* ---------- tabs ---------- */
document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + b.dataset.tab));
    if (b.dataset.tab === "scan") { loadScan(); loadWmi(); }
    if (b.dataset.tab === "software" && !$("#swtable tbody").children.length) loadSoftware();
  })
);

/* ---------- machines ---------- */
let machines = [];
let sortKey = "ip", sortDir = 1;
const ipNum = (ip) => (ip || "").split(".").reduce((a, n) => a * 256 + (+n || 0), 0);

async function loadMachines() {
  machines = await api("/api/machines");
  renderStats();
  renderMachines();
}

function renderStats() {
  const day = machines.filter((m) => Date.now() - new Date(m.last_seen) < 86400000).length;
  const warn = machines.filter((m) => m.flags.length).length;
  const bad = machines.filter((m) => m.flags.some((f) => f.level === "bad")).length;
  const sw = machines.reduce((a, m) => a + m.software_count, 0);
  $("#stats").innerHTML = [
    [machines.length, "เครื่องทั้งหมด"],
    [day, "รายงานใน 24 ชม."],
    [warn, "มีคำเตือน"],
    [bad, "ต้องแก้ไขด่วน"],
    [sw.toLocaleString(), "รายการ software รวม"],
  ].map(([n, t]) => `<div class="stat"><b>${n}</b><span>${t}</span></div>`).join("");
}

function renderMachines() {
  const q = $("#q").value.trim().toLowerCase();
  const f = $("#filter").value;
  let rows = machines.filter((m) => {
    if (q && ![m.ip, m.hostname, m.logged_user, m.os, m.cpu, m.model, m.manufacturer, m.serial, m.mac, ...(m.all_ips || [])].join(" ").toLowerCase().includes(q)) return false;
    if (f === "warn") return m.flags.length > 0;
    if (f === "stale") return Date.now() - new Date(m.last_seen) > 7 * 86400000;
    if (f === "nossd") return !m.disk_types.includes("SSD");
    if (f === "lowram") return (m.ram_gb || 0) < 7.5;
    return true;
  });
  rows.sort((a, b) => {
    let x = a[sortKey], y = b[sortKey];
    if (sortKey === "ip") { x = ipNum(x); y = ipNum(y); }
    if (typeof x === "string") return x.localeCompare(y || "") * sortDir;
    return ((x ?? -1) - (y ?? -1)) * sortDir;
  });
  $("#machines tbody").innerHTML = rows.map((m) => `
    <tr data-id="${esc(m.machine_id)}">
      <td class="mono">${esc(m.ip)}</td>
      <td><b>${esc(m.hostname)}</b><div class="muted">${esc([m.manufacturer, m.model].filter(Boolean).join(" "))}</div></td>
      <td>${esc(m.logged_user || "-")}</td>
      <td>${esc(m.os)}</td>
      <td>${esc(m.cpu)}<div class="muted">${m.cpu_cores ? m.cpu_cores + " cores" : ""}</div></td>
      <td>${gb(m.ram_gb)}</td>
      <td>${gb(m.disk_total_gb)}<div class="muted">${esc(m.disk_types.join("/"))} · ว่าง ${gb(m.disk_free_gb)}</div></td>
      <td>${m.software_count}${m.collection === "wmi" ? ` <span class="badge b-warn" title="ข้อมูลจากการสแกน WMI ไม่มี Agent">WMI</span>` : ""}</td>
      <td title="${esc(fmtDate(m.last_seen))}">${ago(m.last_seen)}</td>
      <td>${badges(m.flags)}</td>
    </tr>`).join("");
  $("#noMachines").hidden = machines.length > 0;
}

$("#q").addEventListener("input", renderMachines);
$("#filter").addEventListener("change", renderMachines);
$("#reload").addEventListener("click", loadMachines);
document.querySelectorAll("#machines thead th[data-k]").forEach((th) =>
  th.addEventListener("click", () => {
    sortDir = sortKey === th.dataset.k ? -sortDir : 1;
    sortKey = th.dataset.k;
    renderMachines();
  })
);
$("#machines tbody").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-id]");
  if (tr) openDetail(tr.dataset.id);
});

/* ---------- detail ---------- */
function kv(obj) {
  return `<table class="kv">${Object.entries(obj).filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join("")}</table>`;
}
function list(title, items, cols) {
  if (!items || !items.length) return "";
  return `<h4 class="section-title">${title}</h4><div class="tablewrap"><table><thead><tr>${cols.map((c) => `<th>${c[0]}</th>`).join("")}</tr></thead>
    <tbody>${items.map((i) => `<tr>${cols.map((c) => `<td>${typeof c[1] === "function" ? c[1](i) : esc(i[c[1]] ?? "")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

async function openDetail(id) {
  const d = await api("/api/machines/" + encodeURIComponent(id));
  const s = d.summary, r = d.report;
  const os = r.os || {}, sys = r.system || {}, mem = r.memory || {};
  $("#detail").innerHTML = `
    <h2>${esc(s.hostname)} <span class="muted mono">${esc(s.ip)}</span></h2>
    <div>${badges(s.flags)}</div>
    <div class="grid2" style="margin-top:12px">
      <div class="card"><h3>เครื่อง</h3>${kv({
        "ผู้ผลิต / รุ่น": esc([sys.manufacturer, sys.model].filter(Boolean).join(" ")),
        "Serial / Service tag": esc(sys.serial), "เมนบอร์ด": esc(sys.board), "BIOS": esc(sys.bios_version),
        "โดเมน / Workgroup": esc(r.domain), "ผู้ใช้ที่ล็อกอิน": esc(r.logged_user),
        "Agent": esc(r.agent_version), "พบครั้งแรก": fmtDate(s.first_seen), "รายงานล่าสุด": fmtDate(s.last_seen),
      })}</div>
      <div class="card"><h3>ระบบปฏิบัติการ</h3>${kv({
        "OS": esc(os.name), "เวอร์ชัน": esc(os.version), "Build": esc(os.build), "สถาปัตยกรรม": esc(os.arch),
        "วันที่ติดตั้ง OS": fmtDate(os.install_date), "บูตล่าสุด": fmtDate(os.last_boot),
        "Antivirus": esc((r.antivirus || []).map((a) => a.name).join(", ") || "-"),
        "Windows Update ล่าสุด": esc(r.last_hotfix || ""),
      })}</div>
    </div>
    ${list("CPU", r.cpu, [["รุ่น", "name"], ["Cores", "cores"], ["Threads", "threads"], ["ความเร็วสูงสุด (MHz)", "max_mhz"]])}
    <h4 class="section-title">หน่วยความจำ (RAM): ${gb(mem.total_gb)}</h4>
    ${list("", mem.modules, [["ช่อง", "slot"], ["ขนาด", (m) => gb(m.capacity_gb)], ["ความเร็ว", "speed"], ["ผู้ผลิต", "manufacturer"], ["Part no.", "part"]])}
    ${list("ฮาร์ดดิสก์", r.disks, [["รุ่น", "model"], ["ขนาด", (x) => gb(x.size_gb)], ["ชนิด", "media"], ["Bus", "bus"],
      ["สุขภาพ", (x) => x.health ? `<span class="badge b-${/healthy|ok|passed/i.test(x.health) ? "ok" : "bad"}">${esc(x.health)}</span>` : "-"]])}
    ${list("พาร์ทิชัน", r.volumes, [["ไดรฟ์", "name"], ["ระบบไฟล์", "fs"], ["ขนาด", (v) => gb(v.size_gb)], ["ว่าง", (v) => gb(v.free_gb)],
      ["ใช้ไป", (v) => { const p = v.size_gb ? 100 - (v.free_gb / v.size_gb) * 100 : 0; return `<div class="bar" title="${p.toFixed(0)}%"><div style="width:${p}%;background:${p > 90 ? "var(--bad)" : p > 80 ? "var(--warn)" : "var(--accent)"}"></div></div>`; }]])}
    ${list("การ์ดจอ", r.gpu, [["รุ่น", "name"], ["หน่วยความจำ", (g) => g.ram_mb ? g.ram_mb + " MB" : "-"], ["Driver", "driver"]])}
    ${list("การ์ดเครือข่าย", r.network, [["ชื่อ", "name"], ["MAC", "mac"], ["IPv4", (n) => esc((n.ipv4 || []).join(", "))], ["Gateway", "gateway"]])}
    ${list("จอภาพ", r.monitors, [["ผู้ผลิต", "manufacturer"], ["รุ่น", "model"], ["Serial", "serial"]])}
    ${list("เครื่องพิมพ์", r.printers, [["ชื่อ", "name"], ["Port", "port"]])}
    <h4 class="section-title">Software ที่ติดตั้ง (${(r.software || []).length})</h4>
    <input id="swfilter" type="search" placeholder="กรองรายการ software" style="width:100%;margin-bottom:8px">
    <div id="swlist"></div>
    ${list("ประวัติการเปลี่ยนแปลง", d.history, [["เวลา", (h) => fmtDate(h.at)], ["เหตุการณ์", "event"]])}
    <p style="margin-top:20px"><button class="btn danger" id="delMachine">ลบเครื่องนี้ออกจากระบบ</button></p>`;
  const sw = (r.software || []).slice().sort((a, b) => (a.name || "").localeCompare(b.name || ""));
  const renderSw = () => {
    const q = $("#swfilter").value.toLowerCase();
    $("#swlist").innerHTML = list("", sw.filter((x) => !q || `${x.name} ${x.publisher}`.toLowerCase().includes(q)),
      [["ชื่อ", "name"], ["เวอร์ชัน", "version"], ["ผู้ผลิต", "publisher"], ["วันที่ติดตั้ง", "install_date"]]);
  };
  $("#swfilter").addEventListener("input", renderSw);
  renderSw();
  $("#delMachine").addEventListener("click", async () => {
    if (!confirm(`ลบ ${s.hostname} ออกจากระบบ? (ถ้า agent ยังทำงานอยู่ เครื่องจะกลับมาในรอบถัดไป)`)) return;
    await api("/api/machines/" + encodeURIComponent(id), { method: "DELETE" });
    closeDetail();
    loadMachines();
  });
  $("#drawer").hidden = false;
}
const closeDetail = () => ($("#drawer").hidden = true);
$("#drawerClose").addEventListener("click", closeDetail);
$(".drawer-bg").addEventListener("click", closeDetail);
document.addEventListener("keydown", (e) => e.key === "Escape" && closeDetail());

/* ---------- software search ---------- */
async function loadSoftware() {
  const rows = await api("/api/software?q=" + encodeURIComponent($("#swq").value.trim()));
  $("#swtable tbody").innerHTML = rows.map((g) => `<tr>
    <td>${esc(g.name)}</td><td>${esc(g.version)}</td><td>${esc(g.publisher)}</td><td>${g.machines.length}</td>
    <td>${g.machines.map((m) => `<span class="badge b-ok" title="${esc(m.ip)}">${esc(m.hostname)}</span>`).join(" ")}</td></tr>`).join("")
    || `<tr><td colspan="5" class="empty">ไม่พบ</td></tr>`;
}
$("#swgo").addEventListener("click", loadSoftware);
$("#swq").addEventListener("keydown", (e) => e.key === "Enter" && loadSoftware());

/* ---------- scan ---------- */
let scanTimer = null;
async function loadScan() {
  const d = await api("/api/scan");
  const st = d.state;
  $("#scanProgress").innerHTML = st.running
    ? `<p>กำลังสแกน ${esc(st.cidr)}: ${st.done}/${st.total} · พบ ${st.found} อุปกรณ์</p><div class="bar"><div style="width:${(st.done / st.total) * 100}%"></div></div>`
    : st.cidr ? `<p class="muted">สแกน ${esc(st.cidr)} เสร็จแล้ว · พบ ${st.found} อุปกรณ์</p>` : "";
  const noAgent = d.devices.filter((x) => !x.agent).length;
  $("#scantable tbody").innerHTML = d.devices.map((x) => `<tr>
    <td class="mono">${esc(x.ip)}</td><td>${esc(x.hostname || "-")}</td><td>${esc(x.guess)}</td>
    <td>${x.ports.map((p) => `<span class="badge b-warn">${p.port} ${esc(p.name)}</span>`).join("")}</td>
    <td>${x.agent ? `<span class="badge b-ok">มี Agent · ${esc(x.agent.hostname)}</span>` : `<span class="badge b-bad">ยังไม่มี</span>`}</td>
    <td>${ago(x.last_seen)}</td></tr>`).join("")
    || `<tr><td colspan="6" class="empty">ยังไม่มีผลสแกน</td></tr>`;
  if (d.devices.length) $("#scanProgress").innerHTML += `<p class="muted">พบทั้งหมด ${d.devices.length} อุปกรณ์ · ยังไม่ติดตั้ง Agent ${noAgent}</p>`;
  clearTimeout(scanTimer);
  if (st.running) scanTimer = setTimeout(loadScan, 1500);
}
$("#scanGo").addEventListener("click", async () => {
  try {
    localStorage.setItem("cidr", $("#cidr").value);
  } catch {}
  try {
    await api("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cidr: $("#cidr").value }) });
    loadScan();
  } catch (e) { alert(e.message); }
});
$("#scanClear").addEventListener("click", async () => { await api("/api/scan", { method: "DELETE" }); loadScan(); });
try { $("#cidr").value = localStorage.getItem("cidr") || ""; } catch {}

/* ---------- agentless WMI scan ---------- */
let wmiTimer = null;
async function loadWmi() {
  const d = await api("/api/wmi-scan");
  $("#wmiUnsupported").hidden = d.supported;
  $("#wmiGo").disabled = !d.supported || d.running;
  if (!d.started) return;
  $("#wmiProgress").innerHTML = (d.running
    ? `<p>กำลังดึงข้อมูล ${d.done}/${d.total} IP · สำเร็จ ${d.ok} เครื่อง</p><div class="bar"><div style="width:${(d.done / d.total) * 100}%"></div></div>`
    : `<p class="muted">เสร็จแล้ว: ดึงข้อมูลสำเร็จ ${d.ok} เครื่อง · ไม่พบ Windows ${d.skipped} IP · ผิดพลาด ${d.results.length - d.ok}</p>`);
  $("#wmiResultWrap").hidden = !d.results.length;
  $("#wmitable tbody").innerHTML = d.results.map((r) => `<tr><td class="mono">${esc(r.ip)}</td>
    <td><span class="badge b-${r.status === "ok" ? "ok" : "bad"}">${r.status === "ok" ? "สำเร็จ" : "ไม่สำเร็จ"}</span></td>
    <td>${esc(r.message)}</td></tr>`).join("");
  clearTimeout(wmiTimer);
  if (d.running) wmiTimer = setTimeout(loadWmi, 2000);
  else loadMachines();
}
$("#wmiGo").addEventListener("click", async () => {
  const body = { targets: $("#wmiTargets").value || $("#cidr").value, username: $("#wmiUser").value, password: $("#wmiPass").value };
  try {
    await api("/api/wmi-scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    $("#wmiPass").value = "";
    loadWmi();
  } catch (e) { alert(e.message); }
});

/* ---------- settings ---------- */
async function loadSettings() {
  const s = await api("/api/settings");
  $("#ver").textContent = "v" + s.version;
  $("#srvUrl").textContent = s.server_url;
  $("#srvToken").textContent = s.agent_token;
  $("#silentCmd").textContent =
`:: รันจาก network share / GPO startup script (ต้องเป็นสิทธิ์ admin)
\\\\SERVER\\share\\NetInventoryAgent-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /SERVER="${s.server_url}" /TOKEN="${s.agent_token}"

:: หรือใช้ PowerShell (ไม่ต้องใช้ไฟล์ติดตั้ง)
powershell -ExecutionPolicy Bypass -File install.ps1 -Server "${s.server_url}" -Token "${s.agent_token}"`;
  $("#linuxCmd").textContent = `sudo ./install.sh "${s.server_url}" "${s.agent_token}"`;
}

loadSettings();
loadMachines();
setInterval(loadMachines, 60000);
