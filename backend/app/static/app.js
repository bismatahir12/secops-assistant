// SecOps Assistant dashboard. Vanilla JS, no build step.
// SECURITY: alert logs/titles come from attackers. Everything dynamic goes through esc() before innerHTML.
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let token = localStorage.getItem("secops_token");
let me = null;

async function api(path, { method = "GET", json, form } = {}) {
  const headers = token ? { Authorization: "Bearer " + token } : {};
  let body;
  if (json !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(json); }
  if (form) body = form;
  const r = await fetch(path, { method, headers, body });
  if (r.status === 401 && token) { logout(); throw new Error("Session expired"); }
  if (r.status === 204) return null;
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = data.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : "Request failed (" + r.status + ")");
  }
  return data;
}
function toast(msg, isErr) {
  const t = document.createElement("div"); t.className = "toast" + (isErr ? " err" : ""); t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), 3500);
}
const badge = (cls, text) => `<span class="badge ${cls}">${esc(String(text).replace("_", " "))}</span>`;
const sev = (s) => (s ? badge("b-" + s, s) : '<span class="mute">n/a</span>');
const verdict = (v) => (v ? badge("v-" + v, v) : '<span class="mute">not investigated</span>');
const status = (s) => badge("s-" + s, s);
const when = (d) => (d ? new Date(d).toLocaleString() : "");
const SEVS = ["critical", "high", "medium", "low", "info"];

function logout() { localStorage.removeItem("secops_token"); token = null; me = null; render(); }

// ---------------------------------------------------------------- auth
function loginView(mode = "login", error = "") {
  $("#root").innerHTML = `<div class="login card"><h1>SecOps Assistant</h1><p class="sub">AI-assisted alert triage for small security teams.</p>
  <form id="f">${mode === "signup" ? '<label>Full name</label><input name="full_name" autocomplete="name">' : ""}
  <label>Email</label><input name="email" type="email" required autocomplete="username">
  <label>Password ${mode === "signup" ? "(min 8 characters)" : ""}</label><input name="password" type="password" required minlength="8" autocomplete="${mode === "signup" ? "new-password" : "current-password"}">
  <p class="err">${esc(error)}</p><div class="row"><button>${mode === "signup" ? "Create account" : "Sign in"}</button>
  <a href="#" id="sw" class="right">${mode === "signup" ? "Have an account? Sign in" : "New here? Sign up"}</a></div></form></div>`;
  $("#sw").onclick = (e) => { e.preventDefault(); loginView(mode === "login" ? "signup" : "login"); };
  $("#f").onsubmit = async (e) => {
    e.preventDefault(); const d = Object.fromEntries(new FormData(e.target));
    try {
      if (mode === "signup") await api("/auth/signup", { method: "POST", json: { email: d.email, password: d.password, full_name: d.full_name || null } });
      const body = new URLSearchParams({ username: d.email, password: d.password });
      const r = await fetch("/auth/login", { method: "POST", body });
      const data = await r.json();
      if (!r.ok) throw new Error(data.detail || "Login failed");
      token = data.access_token; localStorage.setItem("secops_token", token);
      location.hash = "#/"; render();
    } catch (err) { loginView(mode, err.message); }
  };
}

// ---------------------------------------------------------------- shell + router
const ROUTES = [["#/", "Overview", overview], ["#/alerts", "Alerts", alertsView], ["#/systems", "Systems", systemsView],
  ["#/knowledge", "Knowledge base", knowledgeView], ["#/reports", "Reports", reportsView]];

async function render() {
  if (!token) return loginView();
  if (!me) { try { me = await api("/auth/me"); } catch { return loginView(); } }
  const h = location.hash || "#/";
  const nav = ROUTES.map(([href, label]) => `<a href="${href}" class="${h === href || (href !== "#/" && h.startsWith(href)) ? "on" : ""}">${label}</a>`).join("");
  $("#root").innerHTML = `<div class="layout"><aside class="side"><div class="brand">SecOps Assistant<small>alert triage agent</small></div>
  <nav class="nav">${nav}</nav><div class="foot">${esc(me.email)}<br><a href="#" id="lo">Sign out</a> &middot; <a href="/docs" target="_blank">API</a></div></aside><main class="main" id="main">Loading...</main></div>`;
  $("#lo").onclick = (e) => { e.preventDefault(); logout(); };
  const main = $("#main");
  try {
    let m;
    if ((m = h.match(/^#\/alerts\/([\w-]+)$/))) await alertDetail(main, m[1]);
    else if ((m = h.match(/^#\/reports\/([\w-]+)$/))) await reportDetail(main, m[1]);
    else { const route = ROUTES.find(([href]) => href === h) || ROUTES[0]; await route[2](main); }
  } catch (err) { main.innerHTML = `<div class="card err">${esc(err.message)}</div>`; }
}
window.addEventListener("hashchange", render);

async function seedDemo(btn) {
  btn.disabled = true; btn.textContent = "Loading demo data...";
  try { const r = await api("/demo/seed", { method: "POST" }); toast(`Loaded ${r.alerts} alerts, ${r.systems} systems, ${r.runbooks} runbooks`); render(); }
  catch (e) { toast(e.message, true); btn.disabled = false; }
}

// ---------------------------------------------------------------- overview
async function overview(el) {
  const s = await api("/dashboard/summary?days=14");
  if (!s.totals.alerts && !(await api("/systems")).length) {
    el.innerHTML = `<h1>Welcome</h1><p class="sub">Connect a system and send alerts, or explore with sample data.</p>
    <div class="card empty"><p>Nothing here yet. Load sample systems, alerts (SSH brute force, SQL injection, PowerShell intrusion, ...) and runbooks, already triaged by the agent.</p>
    <button id="seed">Load demo data</button> &nbsp; <a href="#/systems">or connect your own system</a></div>`;
    return $("#seed").onclick = (e) => seedDemo(e.target);
  }
  const t = s.totals, max = Math.max(1, ...s.timeline.map((p) => p.count));
  const bw = 100 / s.timeline.length;
  const chart = `<svg viewBox="0 0 100 40" width="100%" height="120" preserveAspectRatio="none">${s.timeline.map((p, i) =>
    `<rect x="${i * bw + 0.6}" y="${36 - (p.count / max) * 34}" width="${bw - 1.2}" height="${(p.count / max) * 34}" fill="var(--accent)" rx="0.6"><title>${esc(p.date)}: ${p.count}</title></rect>`).join("")}</svg>`;
  const sevTotal = Object.values(s.by_severity).reduce((a, b) => a + b, 0) || 1;
  el.innerHTML = `<div class="row"><div><h1>Overview</h1><p class="sub">Last ${s.days} days across all connected systems</p></div>
  <button class="sec right" id="rep">Generate report</button></div>
  <div class="grid g4"><div class="card stat"><div class="n">${t.alerts}</div><div class="l">Alerts received</div></div>
  <div class="card stat"><div class="n" style="color:${t.open_incidents ? "var(--crit)" : "var(--ok)"}">${t.open_incidents}</div><div class="l">Open confirmed incidents</div></div>
  <div class="card stat"><div class="n">${t.uninvestigated}</div><div class="l">Awaiting investigation</div></div>
  <div class="card stat"><div class="n">${Math.round(t.false_positive_rate * 100)}%</div><div class="l">Auto-closable as false positive</div></div></div><br>
  <div class="card"><h2>Open confirmed incidents</h2>${s.open_incidents.length ? `<table><tr><th>Severity</th><th>Incident</th><th>System</th><th>Source</th></tr>${s.open_incidents.map((i) =>
    `<tr class="click" onclick="location.hash='#/alerts/${esc(i.id)}'"><td>${sev(i.severity)}</td><td><b>${esc(i.title)}</b><div class="mute">${esc(i.summary)}</div></td><td>${esc(i.system)}</td><td>${esc(i.source_ip || "")}</td></tr>`).join("")}</table>` : '<p class="mute">No open incidents. Nice.</p>'}</div>
  <div class="grid g2"><div class="card"><h2>Alerts per day</h2>${chart}<div class="row mute"><span>${esc(s.timeline[0].date)}</span><span class="right">${esc(s.timeline.at(-1).date)}</span></div></div>
  <div class="card"><h2>By severity (agent-assessed)</h2>${SEVS.filter((k) => s.by_severity[k]).map((k) => `<div class="row" style="margin:6px 0"><span style="width:70px">${sev(k)}</span>
    <div class="bar" style="flex:1"><i style="width:${(s.by_severity[k] / sevTotal) * 100}%;background:var(--${k === "medium" ? "med" : k === "critical" ? "crit" : k})"></i></div><span>${s.by_severity[k]}</span></div>`).join("")}</div>
  <div class="card"><h2>Top source IPs</h2>${s.top_source_ips.map(([ip, n]) => `<div class="row"><a href="#/alerts?q=${esc(ip)}" onclick="event.preventDefault();alertQuery='${esc(ip)}';location.hash='#/alerts'">${esc(ip)}</a><span class="right mute">${n} alert(s)</span></div>`).join("") || '<p class="mute">None</p>'}</div>
  <div class="card"><h2>MITRE ATT&amp;CK observed</h2>${s.mitre.map(([m, n]) => `<div class="row"><span>${esc(m)}</span><span class="right mute">${n}</span></div>`).join("") || '<p class="mute">None</p>'}</div></div>`;
  $("#rep").onclick = () => (location.hash = "#/reports");
}

// ---------------------------------------------------------------- alerts
let alertQuery = "";
async function alertsView(el) {
  const systems = await api("/systems");
  el.innerHTML = `<div class="row"><div><h1>Alerts</h1><p class="sub">Click an alert to see the agent's investigation</p></div><button class="right" id="new">New alert</button></div>
  <div class="card"><div class="row"><input id="q" placeholder="Search title, rule or IP" style="width:240px" value="${esc(alertQuery)}">
  <select id="st"><option value="">Any status</option><option>new</option><option>triaged</option><option>resolved</option><option>false_positive</option></select>
  <select id="vd"><option value="">Any verdict</option><option>true_positive</option><option>needs_review</option><option>false_positive</option></select></div>
  <div id="list" style="margin-top:10px"></div></div><div id="form"></div>`;
  async function load() {
    const p = new URLSearchParams({ limit: 200 });
    if ($("#q").value) p.set("q", $("#q").value); if ($("#st").value) p.set("status", $("#st").value); if ($("#vd").value) p.set("verdict", $("#vd").value);
    const rows = await api("/alerts?" + p);
    $("#list").innerHTML = rows.length ? `<table><tr><th>Assessed</th><th>Alert</th><th>Verdict</th><th>Status</th><th>Source</th><th>Received</th></tr>${rows.map((a) =>
      `<tr class="click" onclick="location.hash='#/alerts/${esc(a.id)}'"><td>${sev(a.severity || a.reported_severity)}</td><td><b>${esc(a.title)}</b><div class="mute">${esc(a.system_name)} &middot; ${esc(a.rule || "")}</div></td>
      <td>${verdict(a.verdict)}</td><td>${status(a.status)}</td><td>${esc(a.source_ip || "")}</td><td class="mute">${esc(when(a.created_at))}</td></tr>`).join("")}</table>` : '<div class="empty">No alerts match.</div>';
  }
  ["q", "st", "vd"].forEach((id) => ($("#" + id).oninput = load));
  $("#new").onclick = () => {
    if (!systems.length) return toast("Connect a system first (Systems page)", true);
    $("#form").innerHTML = `<div class="card"><h2>New alert (manual)</h2><p class="mute">For machines, use the system's webhook. Paste the log lines that triggered the alert.</p>
    <form id="nf"><div class="row"><div><label>System</label><select name="system_id">${systems.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("")}</select></div>
    <div><label>Reported severity</label><select name="severity"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select></div>
    <div><label>Source IP (optional)</label><input name="source_ip"></div></div>
    <label>Title</label><input name="title" required><label>Log lines</label><textarea name="logs" rows="8"></textarea><br><br><button>Create alert</button></form></div>`;
    $("#nf").onsubmit = async (e) => { e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); if (!d.source_ip) delete d.source_ip;
      try { const a = await api("/alerts", { method: "POST", json: d }); location.hash = "#/alerts/" + a.id; } catch (err) { toast(err.message, true); } };
  };
  await load();
}

async function alertDetail(el, id) {
  const a = await api("/alerts/" + id), inv = a.investigation;
  const actions = inv ? ["immediate", "soon", "routine"].flatMap((p) => inv.recommended_actions.filter((x) => x.priority === p)) : [];
  const rep = inv ? inv.iocs.reputation || {} : {};
  const iocRow = (label, list) => (list || []).map((v) => `<div class="row"><span>${esc(label)}</span><code>${esc(v)}</code>${rep[v] ? badge(rep[v].reputation === "malicious" ? "b-critical" : rep[v].reputation === "suspicious" ? "b-medium" : rep[v].reputation === "internal" ? "b-info" : "b-low", rep[v].reputation) : ""}<span class="mute">${esc((rep[v] || {}).tags?.join(", ") || "")}</span></div>`).join("");
  el.innerHTML = `<p><a href="#/alerts">&larr; Alerts</a></p>
  <div class="row"><div><h1>${esc(a.title)}</h1><p class="sub">${esc(a.system_name)} &middot; rule ${esc(a.rule || "n/a")} &middot; source ${esc(a.source_ip || "n/a")} &middot; ${esc(when(a.created_at))}</p></div>
  <div class="right row">${status(a.status)} <button id="inv">${inv ? "Re-investigate" : "Investigate with AI"}</button></div></div>
  ${inv && inv.status === "failed" ? `<div class="card err">Investigation failed: ${esc(inv.error)}</div>` : ""}
  ${inv && inv.status === "completed" ? `<div class="card"><div class="row">${verdict(inv.verdict)} ${sev(inv.severity)} <span class="mute">confidence ${Math.round(inv.confidence * 100)}%</span>
    <div class="bar" style="width:120px"><i style="width:${inv.confidence * 100}%"></i></div><span class="right mute">${esc(inv.model)}</span></div>
    <p style="margin:12px 0"><b>Assessment.</b> ${esc(inv.summary)}</p>
    ${inv.mitre.length ? `<div>${inv.mitre.map((m) => `<span class="chip">${esc(m.id)} ${esc(m.name)}</span>`).join("")}</div>` : ""}</div>
  <div class="grid g2"><div class="card"><h2>Recommended actions</h2>${actions.map((x) => `<div class="act"><span class="p p-${esc(x.priority)}">${esc(x.priority)}</span><span>${esc(x.action)}</span></div>`).join("") || '<p class="mute">None</p>'}
    ${inv.citations.length ? `<h2 style="margin-top:14px">From your runbooks</h2>${inv.citations.map((c) => `<div class="mute">&ldquo;${esc(c.excerpt)}...&rdquo;<br><b>${esc(c.document)}</b></div>`).join("<br>")}` : ""}</div>
  <div class="card"><h2>Indicators</h2>${iocRow("IP", inv.iocs.ips) + iocRow("Hash", inv.iocs.hashes) + iocRow("Domain", inv.iocs.domains) || '<p class="mute">None extracted</p>'}</div></div>
  <div class="card"><h2>How the agent reached this</h2><details><summary>${inv.tool_trace.length} tool step(s)</summary>${inv.tool_trace.map((t) =>
    `<div style="margin-top:8px"><b>${t.step}. ${esc(t.tool)}</b> <span class="mute">${esc(JSON.stringify(t.arguments))}</span><pre>${esc(JSON.stringify(t.result, null, 1).slice(0, 2500))}</pre></div>`).join("")}</details></div>` : ""}
  <div class="grid g2"><div class="card"><h2>Analyst decision</h2><label>Note</label><textarea id="note" rows="3" style="font-family:inherit">${esc(a.analyst_note || "")}</textarea>
    <div class="row" style="margin-top:10px"><button class="sec" data-s="resolved">Mark resolved</button><button class="sec" data-s="false_positive">False positive</button><button class="sec" data-s="triaged">Reopen</button></div></div>
  <div class="card"><h2>Raw logs</h2><pre>${esc(a.raw_logs || "(no logs attached)")}</pre></div></div>`;
  $("#inv").onclick = async (e) => { e.target.disabled = true; e.target.textContent = "Investigating..."; try { await api(`/alerts/${id}/investigate`, { method: "POST" }); render(); } catch (err) { toast(err.message, true); e.target.disabled = false; } };
  el.querySelectorAll("[data-s]").forEach((b) => (b.onclick = async () => { try { await api("/alerts/" + id, { method: "PATCH", json: { status: b.dataset.s, analyst_note: $("#note").value } }); toast("Saved"); render(); } catch (err) { toast(err.message, true); } }));
}

// ---------------------------------------------------------------- systems
async function systemsView(el, fresh) {
  const systems = await api("/systems");
  el.innerHTML = `<h1>Systems</h1><p class="sub">Each system gets a webhook so your SIEM, firewall or scripts can push alerts in. The agent investigates them automatically.</p>
  <div id="tok"></div><div class="card"><table><tr><th>Name</th><th>Type</th><th>Webhook URL</th><th></th></tr>${systems.map((s) => `<tr><td><b>${esc(s.name)}</b></td><td>${esc(s.system_type)}</td>
  <td><code>${esc(location.origin)}/webhooks/${esc(s.id)}/alerts</code></td><td><button class="sec" data-r="${esc(s.id)}">Rotate token</button></td></tr>`).join("") || '<tr><td colspan="4" class="mute">No systems yet.</td></tr>'}</table></div>
  <div class="card"><h2>Connect a system</h2><form class="row" id="sf"><input name="name" placeholder="e.g. Production web server" required style="width:260px">
  <select name="system_type"><option>linux-server</option><option>web-server</option><option>endpoint</option><option>firewall</option><option>proxy</option><option>generic</option></select><button>Connect</button></form></div>`;
  const showToken = (s) => { $("#tok").innerHTML = `<div class="card" style="border-color:var(--ok)"><h2>${esc(s.name)}: copy this token now, it is shown only once</h2><pre>${esc(s.webhook_token)}</pre>
    <p class="mute">Send alerts like this:</p><pre>curl -X POST ${esc(s.webhook_url)} \\
  -H "X-Webhook-Token: ${esc(s.webhook_token)}" -H "Content-Type: application/json" \\
  -d '{"title":"Failed SSH logins","severity":"high","source_ip":"203.0.113.45","external_id":"siem-1001",
       "logs":["Dec 16 09:00:01 host sshd[1]: Failed password for root from 203.0.113.45 port 4000 ssh2"]}'</pre></div>`; };
  $("#sf").onsubmit = async (e) => { e.preventDefault(); try { const s = await api("/systems", { method: "POST", json: Object.fromEntries(new FormData(e.target)) }); await systemsView(el); showToken(s); } catch (err) { toast(err.message, true); } };
  el.querySelectorAll("[data-r]").forEach((b) => (b.onclick = async () => { if (!confirm("Rotate token? The old one stops working immediately.")) return; const s = await api(`/systems/${b.dataset.r}/rotate-token`, { method: "POST" }); showToken(s); }));
}

// ---------------------------------------------------------------- knowledge base (RAG)
async function knowledgeView(el) {
  const docs = await api("/documents");
  el.innerHTML = `<h1>Knowledge base</h1><p class="sub">Upload your runbooks and policies (.md, .txt, .pdf). The agent cites them in investigations, and you can ask questions here.</p>
  <div class="grid g2"><div class="card"><h2>Documents</h2>${docs.map((d) => `<div class="row" style="margin:6px 0"><b>${esc(d.filename)}</b><span class="mute">${d.chunk_count} passages</span><button class="sec right" data-d="${esc(d.id)}">Delete</button></div>`).join("") || '<p class="mute">No documents yet.</p>'}
  <input type="file" id="file" accept=".md,.txt,.pdf" style="margin-top:12px"></div>
  <div class="card"><h2>Ask your documents</h2><div class="row"><input id="qq" placeholder="How do we contain an SSH brute force attack?" style="flex:1"><button id="ask">Ask</button></div><div id="ans" style="margin-top:12px"></div></div></div>`;
  $("#file").onchange = async (e) => { const f = e.target.files[0]; if (!f) return; const fd = new FormData(); fd.append("file", f);
    try { await api("/documents", { method: "POST", form: fd }); toast("Uploaded"); render(); } catch (err) { toast(err.message, true); } };
  el.querySelectorAll("[data-d]").forEach((b) => (b.onclick = async () => { await api("/documents/" + b.dataset.d, { method: "DELETE" }); render(); }));
  const ask = async () => { const q = $("#qq").value.trim(); if (q.length < 3) return; $("#ans").textContent = "Searching...";
    try { const r = await api("/documents/ask", { method: "POST", json: { question: q } });
      $("#ans").innerHTML = `<pre style="max-height:none;font-family:inherit">${esc(r.answer)}</pre><div class="mute">via ${esc(r.model)}</div>` +
        (r.sources.length ? `<details><summary>${r.sources.length} source passage(s)</summary>${r.sources.map((s) => `<div style="margin-top:6px"><b>${esc(s.document)}</b> <span class="mute">score ${s.score}</span><pre>${esc(s.text)}</pre></div>`).join("")}</details>` : "");
    } catch (err) { $("#ans").innerHTML = `<span class="err">${esc(err.message)}</span>`; } };
  $("#ask").onclick = ask; $("#qq").onkeydown = (e) => e.key === "Enter" && ask();
}

// ---------------------------------------------------------------- reports
function md(src) {
  let html = "", inList = false;
  const inline = (t) => esc(t).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");
  for (const line of src.split("\n")) {
    const li = line.startsWith("- ");
    if (inList && !li) { html += "</ul>"; inList = false; }
    if (li) { if (!inList) { html += "<ul>"; inList = true; } html += `<li>${inline(line.slice(2))}</li>`; }
    else if (line.startsWith("### ")) html += `<h3>${inline(line.slice(4))}</h3>`;
    else if (line.startsWith("## ")) html += `<h2>${inline(line.slice(3))}</h2>`;
    else if (line.startsWith("# ")) html += `<h1>${inline(line.slice(2))}</h1>`;
    else if (line.trim()) html += `<p>${inline(line)}</p>`;
  }
  return html + (inList ? "</ul>" : "");
}
async function reportsView(el) {
  const [reports, systems] = await Promise.all([api("/reports"), api("/systems")]);
  el.innerHTML = `<h1>Reports</h1><p class="sub">Executive summary, open incidents, trends and follow-ups for any period.</p>
  <div class="card"><form class="row" id="rf"><select name="system_id"><option value="">All systems</option>${systems.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("")}</select>
  <select name="days"><option value="7">Last 7 days</option><option value="14" selected>Last 14 days</option><option value="30">Last 30 days</option></select><button>Generate report</button></form></div>
  <div class="card"><table><tr><th>Report</th><th>Generated</th></tr>${reports.map((r) => `<tr class="click" onclick="location.hash='#/reports/${esc(r.id)}'"><td>${esc(r.title)}</td><td class="mute">${esc(when(r.created_at))}</td></tr>`).join("") || '<tr><td colspan="2" class="mute">None yet.</td></tr>'}</table></div>`;
  $("#rf").onsubmit = async (e) => { e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); d.days = +d.days; if (!d.system_id) delete d.system_id;
    try { const r = await api("/reports", { method: "POST", json: d }); location.hash = "#/reports/" + r.id; } catch (err) { toast(err.message, true); } };
}
async function reportDetail(el, id) {
  const r = await api("/reports/" + id);
  el.innerHTML = `<p><a href="#/reports">&larr; Reports</a></p><div class="row"><span class="mute">${esc(when(r.created_at))}</span><button class="sec right" id="dl">Download .md</button></div><div class="card md">${md(r.markdown)}</div>`;
  $("#dl").onclick = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([r.markdown], { type: "text/markdown" })); a.download = "security-report.md"; a.click(); };
}

render();
