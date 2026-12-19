// No innerHTML: scanned-site text is untrusted, so everything is set with textContent.
"use strict";
const $ = (s) => document.querySelector(s), NS = "http://www.w3.org/2000/svg";
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const icon = (n, c) => { const s = document.createElementNS(NS, "svg"), u = document.createElementNS(NS, "use");
  s.setAttribute("class", "ic" + (c ? " " + c : "")); u.setAttribute("href", "#i-" + n); s.append(u); return s; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let currentReport = null, cfgServer = "nginx", sel = null, token = sessionStorage.getItem("vs_token"), user = sessionStorage.getItem("vs_user") || "",
  mode = "login", tab = "scan", current = null, toastT;

// ---- theme: dark by default (like the dashboard design); a saved choice wins
const isDark = () => (document.documentElement.dataset.theme || "dark") === "dark";
function syncTheme() {
  const d = isDark();
  $("#theme").setAttribute("aria-pressed", String(d)); $("#theme").setAttribute("aria-label", d ? "Turn dark mode off" : "Turn dark mode on");
  $("#theme-use").setAttribute("href", d ? "#i-sun" : "#i-moon"); $("#dm-switch").setAttribute("aria-checked", String(d));
}
function setTheme(t) { document.documentElement.dataset.theme = t; try { localStorage.setItem("vs_theme", t); } catch (e) { /* private mode */ } syncTheme(); }
try { const saved = localStorage.getItem("vs_theme"); if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved; } catch (e) { /* ignore */ }
$("#theme").onclick = () => setTheme(isDark() ? "light" : "dark"); $("#dm-switch").onclick = () => setTheme(isDark() ? "light" : "dark");
syncTheme();

const NAMES = { "hdr.csp": "Content Security Policy", "hdr.xfo": "Clickjacking protection", "hdr.hsts": "Forced HTTPS (HSTS)",
  "transport.https": "Uses HTTPS", "tls.verified": "Trusted certificate", "tls.expiry": "Certificate expiry",
  "tls.cipher": "Encryption strength", "banner.server": "Server version hidden", "cms.generator": "Site platform hidden" };
const SUB = { pass: "Passed", fail: "Issue found", unknown: "Not tested" };
const tone = (s) => (s === null || s === undefined ? "na" : s >= 80 ? "good" : s >= 60 ? "mid" : "bad");
const statusOf = (cid) => ((currentReport && currentReport.findings.find((f) => f.check_id === cid)) || {}).status;

function toast(msg) { const t = $("#toast"); t.textContent = msg; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (t.hidden = true), 3500); }
async function api(path, o = {}) {
  const h = {}; if (token) h.Authorization = "Bearer " + token;
  if (o.json) { h["Content-Type"] = "application/json"; o.body = JSON.stringify(o.json); }
  const res = await fetch(path, Object.assign({}, o, { headers: h }));
  if (res.status === 401 && token) { token = null; sessionStorage.clear(); toast("Your session expired. Please log in again."); go("auth"); }
  return res;
}
async function ok(res) { const d = await res.json().catch(() => ({})); if (!res.ok) throw new Error(d.error || "Something went wrong (" + res.status + ")"); return d; }
function ago(iso) { const m = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
function host(u) { try { return new URL(u).host; } catch (e) { return u; } }

function go(name) {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== "s-" + name;
  $("#urlbox").hidden = $("#nav").hidden = name === "auth";
  if (["scan", "history", "account"].includes(name)) tab = name;
  for (const b of document.querySelectorAll(".nav button")) b.classList.toggle("on", name !== "report" && b.dataset.tab === tab);
  window.scrollTo(0, 0);
  if (name === "history" || name === "scan") loadHistory();
}
function signedIn() { $("#who").textContent = user; $("#avatar").textContent = (user[0] || "?").toUpperCase(); go("scan"); }
for (const b of document.querySelectorAll(".nav button")) b.onclick = () => go(b.dataset.tab);

// ---- auth
function setMode(m) { mode = m; $("#m-login").classList.toggle("on", m === "login"); $("#m-signup").classList.toggle("on", m === "signup");
  $("#auth-go").textContent = m === "login" ? "Log in" : "Create account"; $("#auth-msg").textContent = ""; }
$("#m-login").onclick = () => setMode("login"); $("#m-signup").onclick = () => setMode("signup");
async function submitAuth() {
  $("#auth-msg").textContent = "";
  try {
    const d = await ok(await api(mode === "login" ? "/api/login" : "/api/register", { method: "POST", json: { username: $("#user").value.trim(), password: $("#pass").value } }));
    token = d.token; user = $("#user").value.trim(); sessionStorage.setItem("vs_token", token); sessionStorage.setItem("vs_user", user); $("#pass").value = ""; signedIn();
  } catch (e) { $("#auth-msg").textContent = e.message; }
}
$("#eye").onclick = () => { const show = $("#pass").type === "password"; $("#pass").type = show ? "text" : "password";
  $("#eye").setAttribute("aria-pressed", String(show)); $("#eye").setAttribute("aria-label", show ? "Hide password" : "Show password");
  $("#eye-use").setAttribute("href", show ? "#i-eyeoff" : "#i-eye"); $("#pass").focus(); };
$("#auth-go").onclick = submitAuth; $("#pass").onkeydown = (e) => { if (e.key === "Enter") submitAuth(); };
$("#logout").onclick = () => { token = null; sessionStorage.clear(); $("#user").value = ""; $("#pass").type = "password"; go("auth"); };

// ---- scan
async function runScan() {
  const url = $("#url").value.trim(); $("#scan-msg").textContent = "";
  if (!url) { toast("Enter a website address first."); $("#url").focus(); return; }
  const busy = $("#busy"), txt = $("#busy-text"); busy.hidden = false; txt.textContent = "Starting scan…";
  try {
    const { id } = await ok(await api("/api/scan", { method: "POST", json: { url } }));
    const t0 = Date.now();
    for (let i = 0; ; i++) {
      const st = await ok(await api("/api/scan/" + id + "/status"));
      if (st.state === "completed") break;
      if (st.state === "failed") throw new Error(st.error || "The scan failed.");
      if (Date.now() - t0 > 45000) throw new Error("The scan is taking too long. If this is the free hosting plan it may be waking up: wait a minute and try again.");
      txt.textContent = st.state === "queued" ? "Waiting in line…" : "Checking headers, certificate and server details…";
      await sleep(i === 0 ? 500 : 2000);
    }
    busy.hidden = true; await openReport(id);
  } catch (e) { busy.hidden = true; $("#scan-msg").textContent = e.message; toast(e.message); }
}
$("#scan").onclick = runScan; $("#url").onkeydown = (e) => { if (e.key === "Enter") runScan(); };

// ---- report dashboard
async function openReport(id) {
  const { report, comparison } = await ok(await api("/api/scan/" + id)); current = id; currentReport = report;
  const s = report.score, c = report.counts, total = report.findings.length;
  const g = $("#grade"); g.textContent = report.grade; g.className = "grade g-" + tone(s);
  $("#pdot").className = "dot " + (c.fail ? "fail" : c.pass ? "pass" : "unknown");
  $("#score").textContent = s === null ? "Not enough data to grade" : s + " / 100 Health Score";
  $("#passed-line").textContent = c.pass + " of " + total + " checks passed • " + Math.round(report.coverage * 100) + "% tested";
  const st = $("#stack"); st.replaceChildren();
  for (const [n, cls] of [[c.pass, "sp"], [c.fail, "sf"], [c.unknown, "su"]]) if (n) { const i = el("i", cls); i.style.width = (100 * n / total) + "%"; st.append(i); }
  $("#lg-pass").textContent = c.pass + " Passed"; $("#lg-fail").textContent = c.fail + " Issues"; $("#lg-unk").textContent = c.unknown + " Not tested";
  $("#verdict").textContent = s === null ? "Not enough data to give a grade." : c.fail === 0 ? "Strong security basics." : s >= 70 ? "Good start, a few gaps to close." : s >= 50 ? "Several important gaps." : "Serious gaps: fix these first.";
  $("#host").textContent = report.target.url; $("#meta").textContent = report.scoring_scheme + " • processed " + report.processed_at;
  sel = (report.findings.find((f) => f.status === "fail") || report.findings[0]).check_id;
  renderMatrix(); renderEvidence();
  renderCompare(comparison); await renderTrend(report.target.host); renderFix(report, id);
  await loadCfg(cfgServer); go("report");
}
function renderMatrix() {
  const m = $("#matrix"); m.replaceChildren();
  for (const f of currentReport.findings) {
    const b = el("button", "tile " + f.status + (f.check_id === sel ? " sel" : "")); b.type = "button";
    const t = el("b"); t.append(el("i", "dot " + f.status), document.createTextNode(NAMES[f.check_id] || f.check_id)); b.append(t, el("span", null, SUB[f.status]));
    b.onclick = () => { sel = f.check_id; renderMatrix(); renderEvidence(); }; m.append(b);
  }
}
const HDR = { "content-security-policy": "hdr.csp", "strict-transport-security": "hdr.hsts", "x-frame-options": "hdr.xfo", "server": "banner.server", "x-powered-by": "banner.server" };
function line(text, cls, right, cid) {
  const d = el("div", "ln" + (cls ? " " + cls : "") + (cid && cid === sel ? " hl" : "")); d.append(el("span", null, text), el("span", null, right || "")); return d;
}
function renderEvidence() {
  const box = $("#evi"); box.replaceChildren();
  $("#evi-title").textContent = "Annotated HTTP Response Evidence • " + (NAMES[sel] || sel);
  const http = currentReport.http;
  if (!http) { box.append(line("No response was captured for this scan (see the evidence note below).")); }
  else {
    box.append(line("HTTP " + (http.status == null ? "?" : http.status)));
    const present = new Set();
    for (const [k, v] of http.headers) {
      const lk = k.toLowerCase(), cid = HDR[lk], s = cid ? statusOf(cid) : null; present.add(lk);
      box.append(line(k + ": " + v, s === "fail" ? "warn" : s === "pass" ? "ok" : "", s === "pass" ? "✓" : s === "fail" ? "WEAK / EXPOSED" : "", cid));
    }
    for (const [h, cid] of [["Content-Security-Policy", "hdr.csp"], ["Strict-Transport-Security", "hdr.hsts"], ["X-Frame-Options", "hdr.xfo"]])
      if (!present.has(h.toLowerCase()) && statusOf(cid) === "fail") box.append(line("MISSING: " + h, "miss", "Issue", cid));
  }
  const f = currentReport.findings.find((x) => x.check_id === sel); $("#evi-note").textContent = f ? f.evidence : "";
}
async function loadCfg(server) {
  cfgServer = server;
  for (const b of document.querySelectorAll("#rtabs button")) b.classList.toggle("on", b.dataset.srv === server);
  $("#cfg-copy").textContent = server === "prompt" ? "Copy prompt for AI IDE (Cursor / Claude)" : "Copy code snippet";
  try { const d = await ok(await api("/api/scan/" + current + "/config?server=" + server)); $("#cfg-text").textContent = d.config; }
  catch (e) { $("#cfg-text").textContent = "Could not load suggestions."; }
}
for (const b of document.querySelectorAll("#rtabs button")) b.onclick = () => loadCfg(b.dataset.srv);
$("#cfg-copy").onclick = async () => { try { await navigator.clipboard.writeText($("#cfg-text").textContent); toast("Copied."); } catch (e) { toast("Select the text and copy it manually."); } };

function renderCompare(c) {
  const box = $("#compare"); box.hidden = !c; if (!c) return;
  const d = c.score_delta, cls = d === null ? "flat" : d > 0 ? "up" : d < 0 ? "down" : "flat";
  const head = el("div", "row"); head.append(el("h4", null, "Since your last scan"), el("span", null, ago(c.previous_at)));
  const ln = el("div", "cmprow"); ln.append(el("span", "delta " + cls, d === null ? "–" : (d > 0 ? "+" : "") + d + " points"));
  const names = (ids) => ids.map((i) => NAMES[i] || i).join(", ");
  box.replaceChildren(head, ln);
  const chips = el("div", "cmprow");
  if (c.fixed.length) chips.append(el("span", "chip good", c.fixed.length + " fixed: " + names(c.fixed)));
  if (c.new_issues.length) chips.append(el("span", "chip bad", c.new_issues.length + " new: " + names(c.new_issues)));
  if (chips.children.length) box.append(chips);
  else box.append(el("div", "trendnote", d === null ? "Scoring changed since the last scan, so points can't be compared." : "No changes since the last scan."));
}
async function renderTrend(hostName) {
  const box = $("#trend"); box.hidden = true;
  try {
    const { scans } = await ok(await api("/api/history"));
    const pts = scans.filter((r) => r.state === "completed" && r.score !== null && host(r.url) === hostName).reverse().slice(-12);
    if (pts.length < 2) return;
    const bars = el("div", "trendbars");
    for (const r of pts) { const i = el("i", tone(r.score)); i.style.height = Math.max(4, r.score) + "%"; i.title = r.score + " / 100"; bars.append(i); }
    box.replaceChildren(el("h4", null, "Score trend"), bars, el("div", "trendnote", pts.length + " scans, oldest on the left. Latest: " + pts[pts.length - 1].score + " / 100"));
    box.hidden = false;
  } catch (e) { /* trend is optional */ }
}
function renderFix(report, id) {
  const fails = report.findings.filter((f) => f.status === "fail"), box = $("#fixlist"); box.hidden = !fails.length; if (!fails.length) return;
  const key = "vs_fix_" + id; let done = [];
  try { done = JSON.parse(localStorage.getItem(key) || "[]"); } catch (e) { done = []; }
  const items = $("#fixitems"); items.replaceChildren();
  const update = () => { const n = fails.filter((f) => done.includes(f.check_id)).length;
    $("#fixcount").textContent = n + " of " + fails.length + " done"; $("#fixbar").style.width = Math.round(100 * n / fails.length) + "%"; $("#fixbar").className = n === fails.length ? "good" : "";
    try { localStorage.setItem(key, JSON.stringify(done)); } catch (e) { /* private mode */ } };
  for (const f of fails) {
    const lab = el("label"), cb = el("input"); cb.type = "checkbox"; cb.checked = done.includes(f.check_id);
    lab.classList.toggle("done", cb.checked);
    cb.onchange = () => { done = cb.checked ? [...done, f.check_id] : done.filter((x) => x !== f.check_id); lab.classList.toggle("done", cb.checked); update(); };
    lab.append(cb, el("span", null, NAMES[f.check_id] || f.check_id)); items.append(lab);
  }
  update();
}
function download(name, text, type) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); }
const safeName = () => "vulnscan-" + (currentReport.target.host.replace(/[^a-z0-9.-]/g, "_"));
const csvCell = (v) => { let t = String(v == null ? "" : v); if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; };  // stops spreadsheet formula injection
$("#exp-json").onclick = () => download(safeName() + ".json", JSON.stringify(currentReport, null, 2), "application/json");
$("#exp-csv").onclick = () => download(safeName() + ".csv", [["check", "status", "evidence", "how_to_fix"].join(","),
  ...currentReport.findings.map((f) => [f.check_id, f.status, f.evidence, f.remediation].map(csvCell).join(","))].join("\r\n"), "text/csv");
$("#again").onclick = () => { $("#url").focus(); window.scrollTo(0, 0); };
$("#pdf").onclick = async () => {
  const r = await api("/api/scan/" + current + "/pdf"); if (!r.ok) { toast("Could not create the PDF."); return; }
  const a = document.createElement("a"); a.href = URL.createObjectURL(await r.blob()); a.download = "vulnscan-report.pdf"; a.click(); toast("PDF downloaded.");
};
$("#del").onclick = async () => { await api("/api/scan/" + current, { method: "DELETE" }); toast("Scan deleted."); go("history"); };

// ---- history
function row(r) {
  const b = el("button", "item"), t = tone(r.score);
  b.append(el("div", "badge " + t, r.state === "completed" ? r.grade : "!"));
  const tx = el("div", "tx"); tx.append(el("b", null, host(r.url)), el("small", null, (r.state === "completed" ? "" : r.state + " · ") + ago(r.created_at)));
  b.append(tx, el("span", "sc", r.score === null || r.score === undefined ? "–" : r.score));
  b.onclick = async () => { if (r.state === "completed") { try { await openReport(r.id); } catch (e) { toast(e.message); } }
    else { try { const s = await ok(await api("/api/scan/" + r.id + "/status")); toast(s.error || "This scan did not finish."); } catch (e) { toast(e.message); } } };
  return b;
}
async function loadHistory() {
  try {
    const { scans } = await ok(await api("/api/history")), h = $("#history"), rc = $("#recent");
    h.replaceChildren(...(scans.length ? scans.map(row) : [el("div", "empty", "No scans yet. Run your first scan from the box at the top.")]));
    rc.replaceChildren(...(scans.length ? scans.slice(0, 3).map(row) : [el("div", "empty", "Your recent scans will show up here.")]));
  } catch (e) { /* signed out */ }
}
fetch("/api/config").then((r) => r.json()).then((c) => {
  for (const u of c.demo_targets || []) { const b = el("button", null, host(u)); b.onclick = () => { $("#url").value = u; $("#url").focus(); }; $("#demo").append(b); }
  for (const h of c.live_hosts || []) { const b = el("button", "live", h); b.title = "Live scan of your own site"; b.onclick = () => { $("#url").value = "https://" + h; $("#url").focus(); }; $("#demo").append(b); }
});
if (token) signedIn(); else go("auth");
