// No innerHTML: scanned-site text is untrusted, so everything is set with textContent.
"use strict";
const $ = (s) => document.querySelector(s), NS = "http://www.w3.org/2000/svg";
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const icon = (n, c) => { const s = document.createElementNS(NS, "svg"), u = document.createElementNS(NS, "use");
  s.setAttribute("class", "ic" + (c ? " " + c : "")); u.setAttribute("href", "#i-" + n); s.append(u); return s; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let token = sessionStorage.getItem("vs_token"), user = sessionStorage.getItem("vs_user") || "", mode = "login", tab = "scan", current = null, toastT;

// ---- theme: a saved choice wins; otherwise follow the device setting
const sysDark = window.matchMedia("(prefers-color-scheme: dark)");
const isDark = () => (document.documentElement.dataset.theme || (sysDark.matches ? "dark" : "light")) === "dark";
function syncTheme() {
  const d = isDark();
  $("#theme").setAttribute("aria-pressed", String(d)); $("#theme").setAttribute("aria-label", d ? "Turn dark mode off" : "Turn dark mode on");
  $("#theme-use").setAttribute("href", d ? "#i-sun" : "#i-moon"); $("#dm-switch").setAttribute("aria-checked", String(d));
}
function setTheme(t) { document.documentElement.dataset.theme = t; try { localStorage.setItem("vs_theme", t); } catch (e) { /* private mode */ } syncTheme(); }
try { const saved = localStorage.getItem("vs_theme"); if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved; } catch (e) { /* ignore */ }
$("#theme").onclick = () => setTheme(isDark() ? "light" : "dark"); $("#dm-switch").onclick = () => setTheme(isDark() ? "light" : "dark");
sysDark.addEventListener("change", syncTheme); syncTheme();

const NAMES = { "hdr.csp": "Content Security Policy", "hdr.xfo": "Clickjacking protection", "hdr.hsts": "Forced HTTPS (HSTS)",
  "transport.https": "Uses HTTPS", "tls.verified": "Trusted certificate", "tls.expiry": "Certificate expiry",
  "tls.cipher": "Encryption strength", "banner.server": "Server version hidden", "cms.generator": "Site platform hidden" };
const tone = (s) => (s === null || s === undefined ? "na" : s >= 80 ? "good" : s >= 60 ? "mid" : "bad");

function toast(msg) { const t = $("#toast"); t.textContent = msg; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (t.hidden = true), 3500); }
async function api(path, o = {}) {
  const h = {}; if (token) h.Authorization = "Bearer " + token;
  if (o.json) { h["Content-Type"] = "application/json"; o.body = JSON.stringify(o.json); }
  return fetch(path, Object.assign({}, o, { headers: h }));
}
async function ok(res) { const d = await res.json().catch(() => ({})); if (!res.ok) throw new Error(d.error || "Something went wrong (" + res.status + ")"); return d; }
function ago(iso) { const m = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
function host(u) { try { return new URL(u).host; } catch (e) { return u; } }

function go(name) {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== "s-" + name;
  $("#tabs").hidden = name === "auth";
  if (["scan", "history", "account"].includes(name)) tab = name;
  for (const b of document.querySelectorAll(".tabs button")) b.classList.toggle("on", b.dataset.tab === tab);
  window.scrollTo(0, 0);
  if (name === "history" || name === "scan") loadHistory();
}
function signedIn() { $("#who").textContent = user; $("#avatar").textContent = (user[0] || "?").toUpperCase(); go("scan"); }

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
for (const b of document.querySelectorAll(".tabs button")) b.onclick = () => go(b.dataset.tab);

// ---- scan
async function runScan() {
  const url = $("#url").value.trim(); $("#scan-msg").textContent = "";
  if (!url) { $("#scan-msg").textContent = "Enter a website address first."; return; }
  const busy = $("#busy"), txt = $("#busy-text"); busy.hidden = false; txt.textContent = "Starting scan…";
  try {
    const { id } = await ok(await api("/api/scan", { method: "POST", json: { url } }));
    for (let i = 0; ; i++) {
      const st = await ok(await api("/api/scan/" + id + "/status"));
      if (st.state === "completed") break;
      if (st.state === "failed") throw new Error(st.error || "The scan failed.");
      txt.textContent = st.state === "queued" ? "Waiting in line…" : "Checking headers, certificate and server details…";
      await sleep(i === 0 ? 500 : 2000);
    }
    busy.hidden = true; await openReport(id);
  } catch (e) { busy.hidden = true; $("#scan-msg").textContent = e.message; }
}
$("#scan").onclick = runScan; $("#url").onkeydown = (e) => { if (e.key === "Enter") runScan(); };

// ---- report
async function openReport(id) {
  const { report } = await ok(await api("/api/scan/" + id)); current = id;
  const s = report.score, t = tone(s), c = report.counts;
  $("#host").textContent = report.target.host; $("#grade").textContent = report.grade; $("#score").textContent = s === null ? "not enough data" : s + " / 100";
  const m = $("#meter"); m.replaceChildren(); const lit = Math.round((s || 0) / 5);
  for (let i = 0; i < 20; i++) { const seg = el("i"); m.append(seg);
    if (i < lit) { seg.style.transitionDelay = i * 40 + "ms"; requestAnimationFrame(() => requestAnimationFrame(() => seg.classList.add("on", t))); } }
  $("#verdict").textContent = s === null ? "Not enough data to give a grade." : s >= 90 ? "Strong security basics." : s >= 70 ? "Good start, a few gaps to close." : s >= 50 ? "Several important gaps." : "Serious gaps: fix these first.";
  $("#chips").replaceChildren(el("span", "chip good", c.pass + " passed"), el("span", "chip bad", c.fail + " to fix"), el("span", "chip mid", c.unknown + " not tested"));
  $("#cov").textContent = Math.round(report.coverage * 100) + "%"; $("#covbar").style.width = Math.round(report.coverage * 100) + "%";
  const groups = $("#groups"); groups.replaceChildren();
  for (const [st, title, cls, ic] of [["fail", "Needs attention", "bad", "alert"], ["unknown", "Could not be tested", "mid", "help"], ["pass", "Looking good", "good", "check"]]) {
    const items = report.findings.filter((f) => f.status === st); if (!items.length) continue;
    groups.append(el("h3", "group", title + " (" + items.length + ")"));
    for (const f of items) {
      const d = el("details", "chk " + cls); d.open = st === "fail";
      const sum = el("summary"); sum.append(icon(ic), el("span", null, NAMES[f.check_id] || f.check_id), icon("chev", "chev")); d.append(sum);
      const b = el("div", "body"); b.append(el("div", null, f.evidence));
      if (f.remediation) { b.append(el("div", "fixh", "How to fix"), el("pre", null, f.remediation)); }
      d.append(b); groups.append(d);
    }
  }
  go("report");
}
$("#back").onclick = () => go(tab);
$("#again").onclick = () => { go("scan"); $("#url").focus(); };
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
    h.replaceChildren(...(scans.length ? scans.map(row) : [el("div", "empty", "No scans yet. Run your first scan from the Scan tab.")]));
    rc.replaceChildren(...(scans.length ? scans.slice(0, 3).map(row) : [el("div", "empty", "Your recent scans will show up here.")]));
  } catch (e) { /* signed out */ }
}
fetch("/api/config").then((r) => r.json()).then((c) => {
  for (const u of c.demo_targets || []) { const b = el("button", null, host(u)); b.onclick = () => { $("#url").value = u; $("#url").focus(); }; $("#demo").append(b); }
});
if (token) signedIn(); else go("auth");
