// No innerHTML anywhere: evidence text comes from scanned (untrusted) sites, so it is only ever set via textContent.
"use strict";
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("vs_token");
let currentId = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (token) headers["Authorization"] = "Bearer " + token;
  if (opts.json) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  return res;
}
async function jsonOrErr(res) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "request failed (" + res.status + ")");
  return data;
}
function setSignedIn(name) {
  $("auth").classList.toggle("hidden", !!token);
  $("app").classList.toggle("hidden", !token);
  $("history-card").classList.toggle("hidden", !token);
  if (token) { $("who").textContent = name || sessionStorage.getItem("vs_user") || ""; loadHistory(); }
}
async function authenticate(kind) {
  $("auth-msg").textContent = "";
  try {
    const data = await jsonOrErr(await api("/api/" + kind, { method: "POST", json: { username: $("user").value, password: $("pass").value } }));
    token = data.token; sessionStorage.setItem("vs_token", token); sessionStorage.setItem("vs_user", $("user").value);
    $("pass").value = ""; setSignedIn($("user").value);
  } catch (e) { $("auth-msg").textContent = e.message; $("auth-msg").className = "msg err"; }
}
$("login").onclick = () => authenticate("login");
$("register").onclick = () => authenticate("register");
$("logout").onclick = () => { token = null; sessionStorage.clear(); $("report").classList.add("hidden"); setSignedIn(); };

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
$("scan").onclick = async () => {
  const msg = $("scan-msg"); msg.className = "msg"; msg.textContent = "Submitting…";
  try {
    const { id } = await jsonOrErr(await api("/api/scan", { method: "POST", json: { url: $("url").value } }));
    for (;;) {                                   // poll every 2 s until the job finishes
      const st = await jsonOrErr(await api("/api/scan/" + id + "/status"));
      msg.textContent = "Status: " + st.state;
      if (st.state === "completed") break;
      if (st.state === "failed") throw new Error(st.error || "scan failed");
      await sleep(2000);
    }
    await showReport(id); msg.textContent = "Done."; loadHistory();
  } catch (e) { msg.textContent = e.message; msg.className = "msg err"; }
};

async function showReport(id) {
  const { report } = await jsonOrErr(await api("/api/scan/" + id));
  currentId = id;
  $("report").classList.remove("hidden");
  const s = report.score;
  $("gauge-fill").setAttribute("stroke-dasharray", (s === null ? 0 : s) + " 100");
  $("gauge-fill").setAttribute("stroke", s === null ? "#999" : s >= 80 ? "#1a7f37" : s >= 60 ? "#b58900" : "#c62828");
  $("gauge-grade").textContent = report.grade;
  $("gauge-score").textContent = s === null ? "not enough data" : s + " / 100";
  const meta = $("meta"); meta.replaceChildren(
    el("div", "Target: " + report.target.url), el("div", "Coverage: " + Math.round(report.coverage * 100) + "%"),
    el("div", "Scheme: " + report.scoring_scheme), el("div", "Observed: " + (report.observed_at || "n/a")),
    el("div", "Processed: " + report.processed_at));
  const tb = $("findings"); tb.replaceChildren();
  const fixes = $("fixes"); fixes.replaceChildren();
  for (const f of report.findings) {
    const tr = el("tr"); tr.append(el("td", f.check_id), el("td", f.status.toUpperCase(), f.status), el("td", f.evidence));
    tb.append(tr);
    if (f.remediation) { fixes.append(el("b", f.check_id + " (" + f.status + ")"), el("pre", f.remediation)); }
  }
}
$("pdf").onclick = async () => {
  const res = await api("/api/scan/" + currentId + "/pdf");
  if (!res.ok) return;
  const a = document.createElement("a"); a.href = URL.createObjectURL(await res.blob()); a.download = "vulnscan-report.pdf"; a.click();
};
async function loadHistory() {
  try {
    const { scans } = await jsonOrErr(await api("/api/history"));
    const tb = $("history"); tb.replaceChildren();
    for (const r of scans) {
      const tr = el("tr");
      const view = el("button", "View", "secondary"); view.disabled = r.state !== "completed"; view.onclick = () => showReport(r.id);
      const del = el("button", "Delete", "secondary"); del.onclick = async () => { await api("/api/scan/" + r.id, { method: "DELETE" }); loadHistory(); };
      const act = el("td"); act.append(view, " ", del);
      tr.append(el("td", r.created_at), el("td", r.url), el("td", r.state), el("td", r.score === null ? "–" : r.score),
                el("td", r.grade || "–"), el("td", r.coverage === null ? "–" : Math.round(r.coverage * 100) + "%"), act);
      tb.append(tr);
    }
  } catch (e) { /* signed out */ }
}
fetch("/api/config").then((r) => r.json()).then((c) => {
  if (c.demo_targets && c.demo_targets.length) $("demo").textContent = "Offline demo targets: " + c.demo_targets.join("  ·  ");
});
setSignedIn();
