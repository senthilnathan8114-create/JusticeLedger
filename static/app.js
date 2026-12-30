/* Justice Ledger web client - vanilla JS, talks to the Flask API. All dynamic text goes through esc() (XSS-safe). */
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const S = { token: null, user: null };
try { S.token = sessionStorage.getItem("jl_token"); } catch (e) { }

const ORG = ["court", "police", "registry", "legal_service"];
const ROLE_LABEL = { admin: "Administrator", member: "Member", court: "Court", police: "Police", registry: "Registration office", legal_service: "Legal service" };
const can = p => { const r = S.user?.role; if (r === "admin") return true;
  const m = { member: ["doc", "case", "hearing", "evidence", "ai", "share", "report"], court: ["doc", "case", "hearing", "ai", "share"], police: ["doc", "case", "ai", "share"], registry: ["doc", "ai", "share"], legal_service: ["doc", "case", "ai", "share"] };
  return (m[r] || []).includes(p); };
const isOrg = () => ORG.includes(S.user?.role);

function toast(msg) { const box = $("#toast"), d = document.createElement("div"); d.textContent = msg; d.title = "Click to dismiss"; d.onclick = () => d.remove(); box.appendChild(d);
  while (box.children.length > 3) box.firstChild.remove();   // never let notices pile up the screen
  setTimeout(() => d.remove(), 4000); }
/* confirmation dialog for consequential actions: resolves true only on an explicit click of the confirm button */
function confirmBox(title, message, okLabel = "Confirm") {
  return new Promise(res => { const m = modal(title, `<div class="cfm"><p>${message}</p><div class="row" style="justify-content:flex-end;gap:8px"><button class="btn" data-no>Cancel</button><button class="btn p" data-yes>${esc(okLabel)}</button></div></div>`);
    let done = false; const fin = v => { if (!done) { done = true; res(v); } };
    m.el.addEventListener("click", e => { if (e.target.closest("[data-yes]")) { fin(true); m.close(); } else if (e.target.closest("[data-no]")) { fin(false); m.close(); } else if (e.target === m.el || e.target.dataset.x !== undefined) fin(false); });
    document.addEventListener("keydown", function k(e) { if (e.key === "Escape") { fin(false); document.removeEventListener("keydown", k); } });
    const y = m.el.querySelector("[data-no]"); if (y) y.focus(); });
}

/* Step-up: sensitive changes re-confirm the password (and, when replacing an authenticator, a current code). Resolves {password, code} or null. */
function askPassword(title, why, needCode) {
  return new Promise(res => { const m = modal(title, `<form id="su"><p class="muted">${esc(why)}</p><label for="sp">Your password</label><input id="sp" name="password" type="password" autocomplete="current-password" required>${needCode ? `<label for="sc">Current authenticator code</label><input id="sc" name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required>` : ""}<div class="row" style="justify-content:flex-end;gap:8px;margin-top:10px"><button type="button" class="btn" data-no>Cancel</button><button class="btn p">Continue</button></div></form>`);
    let done = false; const fin = v => { if (!done) { done = true; res(v); } };
    m.el.querySelector("#su").onsubmit = e => { e.preventDefault(); fin(Object.fromEntries(new FormData(e.target))); m.close(); };
    m.el.addEventListener("click", e => { if (e.target.closest("[data-no]")) { fin(null); m.close(); } else if (e.target === m.el || e.target.dataset.x !== undefined) fin(null); });
    const i = m.el.querySelector("#sp"); if (i) i.focus(); });
}

async function api(path, o = {}) {
  const h = {}; if (S.token) h.Authorization = "Bearer " + S.token;
  let body; if (o.json) { h["Content-Type"] = "application/json"; body = JSON.stringify(o.json); } else if (o.form) body = o.form;
  const r = await fetch("/api" + path, { method: o.method || (body ? "POST" : "GET"), headers: h, body });
  if (o.blob && r.ok) return r.blob();
  let data = {}; try { data = await r.json(); } catch (e) { }
  if (r.status === 401 && S.token && !o.noAuthRedirect) { logout(true); throw new Error("Session expired"); }
  if (!r.ok) { const e = new Error(data.error || r.statusText); e.data = data; e.status = r.status; throw e; }
  return data;
}
const run = async (fn) => { try { return await fn(); } catch (e) { toast(e.message); } };
function saveBlob(blob, name) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }

function modal(title, html, wide) {
  const bg = document.createElement("div"); bg.className = "modal-bg";
  bg.innerHTML = `<div class="modal ${wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-label="${esc(title)}"><div class="row sp"><h2>${esc(title)}</h2><button class="btn s" data-x aria-label="Close">✕</button></div><div data-body>${html}</div></div>`;
  const close = () => bg.remove();
  bg.addEventListener("click", e => { if (e.target === bg || e.target.dataset.x !== undefined) close(); });
  document.addEventListener("keydown", function k(e) { if (e.key === "Escape") { close(); document.removeEventListener("keydown", k); } });
  document.body.appendChild(bg); const f = bg.querySelector("input,select,textarea"); if (f) f.focus();
  return { el: bg, close, body: bg.querySelector("[data-body]") };
}
const pill = s => { const m = { Verified: "ok", verified: "ok", approved: "ok", Active: "ok", Scheduled: "ok", intact: "ok", Pending: "warn", pending: "warn", consent_required: "warn", suspicious: "warn", Flagged: "bad", Tampered: "bad", rejected: "bad", TAMPERED: "bad", Closed: "" };
  return `<span class="pill ${m[s] ?? ""}">${esc(String(s).replace("_", " "))}</span>`; };
const fmt = t => (t || "").replace("T", " ").replace(/\+00:00$/, " UTC");
const shortH = h => h ? esc(h.slice(0, 10)) + "…" + esc(h.slice(-6)) : "";

/* ---------------------------------------------------------------- session */
function logout(silent) { const wasAdmin = S.user && S.user.role === "admin"; if (!silent && S.token) api("/auth/logout", { method: "POST" }).catch(() => { }); S.token = S.user = null; try { sessionStorage.removeItem("jl_token"); } catch (e) { } location.hash = wasAdmin ? "#/admin" : ""; render(); }
function startSession(d) { S.token = d.token; S.user = d.user; try { sessionStorage.setItem("jl_token", d.token); } catch (e) { } location.hash = "#/dashboard"; render(); if (typeof welcomeSplash === "function") welcomeSplash(); }

/* ---------------------------------------------------------------- login */
function loginView(mode = "signin") {
  $("#app").innerHTML = `<div class="login"><div class="panel box">
  <div class="brand"><div class="logo">${scale()}</div><div>JusticeLedger<div class="muted small">Legal eVault</div></div></div>
  <div class="tabs" role="tablist"><button data-m="signin" class="${mode === "signin" ? "on" : ""}">Sign in</button><button data-m="create" class="${mode === "create" ? "on" : ""}">Create account</button><button data-m="qr" class="${mode === "qr" ? "on" : ""}">My QR</button></div>
  <form id="lf">${mode === "signin" ? `
    <label for="u">Username</label><input id="u" name="username" autocomplete="username" required>
    <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
    <div id="otpbox" hidden><label for="o">One-time code (OTP)</label><input id="o" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></div>
    <p><button class="btn p" style="width:100%">Sign in</button></p><p class="small" style="text-align:center;margin:0 0 8px"><a href="#/admin">Administrator? Sign in to the admin portal →</a></p>${window.PublicKeyCredential ? `<p><button type="button" class="btn" id="pk" style="width:100%">Sign in with passkey (biometric / PIN)</button></p>` : ""}` : mode === "create" ? `
    <label for="n">Full name</label><input id="n" name="full_name" required>
    <label for="u">Username <span class="muted small">(3-20: letters, numbers, _)</span></label><input id="u" name="username" pattern="[A-Za-z0-9_]{3,20}" required>
    <label for="p">Password <span class="muted small">(8+, letters and numbers)</span></label><input id="p" name="password" type="password" minlength="8" autocomplete="new-password" required>
    <p><button class="btn p" style="width:100%">Create account</button></p>` : `
    <p class="muted small">Your administrator gives you a one-time QR code (valid 10 minutes). Paste the code text below${"BarcodeDetector" in window ? ", or scan it with your camera" : ""}.</p>
    <label for="q">QR code text</label><input id="q" placeholder="JLQR-…" required>
    ${"BarcodeDetector" in window ? `<p><button type="button" class="btn" id="scan" style="width:100%">Scan QR with camera</button></p><video id="vid" hidden playsinline style="width:100%;border-radius:10px"></video>` : ""}
    <p><button class="btn p" style="width:100%">Sign in with QR</button></p>`}
  </form><div class="muted small center">Prototype - sample accounts come from <code>python seed.py</code></div></div></div>`;
  document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => loginView(b.dataset.m));
  let challenge = null;
  $("#lf").onsubmit = e => { e.preventDefault(); run(async () => {
    const f = Object.fromEntries(new FormData(e.target));
    if (mode === "create") return startSession(await api("/auth/register", { json: f }));
    if (mode === "qr") return startSession(await api("/auth/qr-login", { json: { token: $("#q").value.trim() } }));
    if (challenge) return startSession(await api("/auth/otp/verify", { json: { challenge, code: $("#o").value } }));
    const d = await api("/auth/login", { json: f, noAuthRedirect: true });
    if (d.otp_required) { challenge = d.challenge; $("#otpbox").hidden = false; $("#o").focus(); toast("Enter your OTP code"); } else startSession(d);
  }); };
  if ($("#pk")) $("#pk").onclick = () => run(async () => startSession(await passkeyLogin($("#u").value.trim())));
  if ($("#scan")) $("#scan").onclick = async () => { try {
    const v = $("#vid"); v.hidden = false; v.srcObject = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } }); await v.play();
    const det = new BarcodeDetector({ formats: ["qr_code"] });
    const t = setInterval(async () => { const c = await det.detect(v).catch(() => []); if (c.length) { clearInterval(t); $("#q").value = c[0].rawValue; v.srcObject.getTracks().forEach(x => x.stop()); v.hidden = true; } }, 400);
  } catch (e) { toast("Camera unavailable - paste the code instead"); } };
}
const scale = () => `<svg width="20" height="20" viewBox="0 0 32 32" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"><path d="M16 6v18M8 24h16M7 12h18M7 12l-3 7h6zM25 12l-3 7h6z"/></svg>`;

/* ---------------------------------------------------------------- shell */
const NAV = [["dashboard", "Dashboard", () => true], ["documents", "Legal Documents", () => can("doc")], ["evidence", "Evidence Vault", () => can("evidence")],
  ["cases", "Case Papers", () => can("case")], ["hearings", "Hearings", () => can("hearing")], ["sharing", "Sharing", () => can("share") || S.user.role === "admin"], ["disputes", "Ownership Disputes", () => can("doc") || S.user.role === "admin"],
  ["members", "Members", () => S.user.role === "admin"], ["REPORTS"], ["reports", "Reports", () => can("report")], ["activity", "Activity Log", () => S.user.role === "admin"],
  ["ledger", "Blockchain Ledger", () => true], ["verify", "Verify Document", () => true], ["security", "My Security", () => true], ["settings", "Settings", () => S.user.role === "admin"]];

function shell(route, html) {
  const nav = NAV.map(n => n[0] === "REPORTS" ? (can("report") ? `<div class="sec">Insight</div>` : "") : n[2]() ? `<a href="#/${n[0]}" class="${route === n[0] ? "on" : ""}">${esc(n[1])}</a>` : "").join("");
  $("#app").innerHTML = `<div class="layout"><aside class="side"><div class="brand"><div class="logo">${scale()}</div>JusticeLedger</div><nav class="nav">${nav}</nav></aside>
  <main class="main"><div class="top"><div class="muted small" id="clock"></div><div class="who"><div class="pwrap"><button class="whoBtn" id="pm" aria-haspopup="true" aria-expanded="false" title="Your profile"><span class="avatar">${esc(S.user.full_name[0].toUpperCase())}</span><span class="wn"><b>${esc(S.user.full_name)}</b><span class="muted small">${esc(ROLE_LABEL[S.user.role] || S.user.role)}</span></span><span class="caret" aria-hidden="true">▾</span></button>
    <div class="pmenu" id="pmenu" hidden role="menu"><div class="phead"><span class="avatar big">${esc(S.user.full_name[0].toUpperCase())}</span><div><b>${esc(S.user.full_name)}</b><div class="muted small">@${esc(S.user.username)} · ${esc(ROLE_LABEL[S.user.role] || S.user.role)}</div>${S.user.email ? `<div class="small">${esc(S.user.email)}</div>` : ""}${S.user.phone ? `<div class="small">${esc(S.user.phone)}</div>` : ""}</div></div>
    <button role="menuitem" id="pe">✎ Edit profile</button><button role="menuitem" data-go="security">🔐 My security</button><button role="menuitem" data-go="activity">📜 Activity log</button></div></div><button class="btn s" id="lo">Logout</button></div></div></div>${html}</main></div>`;
  $("#lo").onclick = () => logout();
  const pm = $("#pm"), pmenu = $("#pmenu"), shut = () => { pmenu.hidden = true; pm.setAttribute("aria-expanded", "false"); };
  pm.onclick = e => { e.stopPropagation(); pmenu.hidden = !pmenu.hidden; pm.setAttribute("aria-expanded", String(!pmenu.hidden)); };
  pmenu.onclick = e => { const b = e.target.closest("button"); if (!b) return; shut(); if (b.id === "pe") editProfile(); else if (b.dataset.go) location.hash = "#/" + b.dataset.go; };
  document.addEventListener("click", function c(e) { if (!document.body.contains(pm)) return document.removeEventListener("click", c); if (!pmenu.contains(e.target)) shut(); });
  document.addEventListener("keydown", function k(e) { if (!document.body.contains(pm)) return document.removeEventListener("keydown", k); if (e.key === "Escape") shut(); }); const tick = () => { const c = $("#clock"); if (c) c.textContent = new Date().toLocaleString(); }; tick();
}

const VIEWS = {};
async function render() {
  const h = location.hash.replace(/^#\/?/, "");
  const [route, ...rest] = h.split("/");
  if (route === "verify" && rest[0]) return publicVerify(rest[0], new URLSearchParams(location.hash.split("?")[1] || "").get("h"));
  if (!S.token) return route === "admin" ? adminLoginView() : loginView();
  if (!S.user) { try { S.user = (await api("/auth/me")).user; } catch (e) { return route === "admin" ? adminLoginView() : loginView(); } }
  if (S.user.must_change && !window.__mc) { window.__mc = 1; toast("An administrator reset your password - set a new one to continue"); setTimeout(() => editProfile(), 300); }
  const r = (NAV.find(n => n[0] === route && n[2]?.()) ? route : "dashboard");
  shell(r, `<div class="muted">Loading…</div>`);
  try { await VIEWS[r](); } catch (e) { $(".main").insertAdjacentHTML("beforeend", `<div class="notice bad">${esc(e.message)}</div>`); }
}
window.addEventListener("hashchange", render);
const main = html => { const m = $(".main"); [...m.children].slice(1).forEach(c => c.remove()); m.insertAdjacentHTML("beforeend", html); };

/* ---------------------------------------------------------------- dashboard */
VIEWS.dashboard = async () => {
  const d = await api("/dashboard"); const h = new Date().getHours();
  main(`<div class="top"><div><h1>Good ${h < 12 ? "morning" : h < 18 ? "afternoon" : "evening"}, ${esc(S.user.full_name.split(" ")[0])}</h1><div class="muted">Overview of your legal eVault</div></div>
  <div class="row noprint">${can("doc") && S.user.role !== "court" ? `<a class="btn p" href="#/documents" data-new="doc">+ Document</a>` : ""}${can("case") && (S.user.role === "admin" || S.user.role === "member") ? `<a class="btn" href="#/cases" data-new="case">+ Case</a>` : ""}</div></div>
  <div class="cards"><div class="card stat"><b>${d.documents}</b><span>Legal documents</span></div><div class="card stat"><b>${d.evidence}</b><span>Protected evidence</span></div>
  <div class="card stat"><b>${d.cases}</b><span>Active cases</span></div><div class="card stat"><b>${d.hearings}</b><span>Hearings</span></div><div class="card stat"><b>${d.chain_height}</b><span>Blocks on ledger</span></div></div>
  <div class="grid2"><div class="panel"><h2>Recent activity</h2>${d.recent.map(a => `<div style="margin:8px 0"><b>${esc(a.username)}</b> - ${esc(a.action.replaceAll("_", " ").toLowerCase())} <span class="muted small">${esc(a.detail || "")}</span><div class="muted small">${esc(fmt(a.ts))}</div></div>`).join("") || `<span class="muted">No activity yet</span>`}</div>
  <div class="panel"><h2>Upcoming hearings</h2>${d.upcoming.map(x => `<div style="margin:8px 0"><b>${esc(x.title)}</b> · ${esc(x.case_no)}<div class="muted small">${esc(x.hearing_date)} - ${esc(x.court)}</div></div>`).join("") || `<span class="muted">None scheduled</span>`}</div></div>`);
  document.querySelectorAll("[data-new]").forEach(a => a.addEventListener("click", () => setTimeout(() => (a.dataset.new === "doc" ? uploadModal : caseModal)(), 150)));
};

/* ---------------------------------------------------------------- documents */
VIEWS.documents = async () => {
  const docs = await api("/documents");
  main(`<div class="top"><h1>Legal Documents</h1><div class="row noprint"><input id="q" placeholder="Search documents…" style="width:220px">${can("doc") && S.user.role !== "court" && !isOrg() ? `<button class="btn p" id="up">+ Upload</button>` : ""}</div></div>
  ${isOrg() ? `<div class="notice">You can see documents here only after the owner has granted consent and an administrator has approved your request (see Sharing).</div>` : ""}
  <div class="panel tw"><table><thead><tr><th>ID</th><th>Title</th><th>Status</th><th>Ver.</th><th>SHA-256</th><th>Block</th><th></th></tr></thead><tbody id="rows"></tbody></table></div>`);
  const draw = () => { const q = $("#q").value.toLowerCase(); $("#rows").innerHTML = docs.filter(d => (d.title + d.doc_no + d.doc_type).toLowerCase().includes(q)).map(d => `<tr><td>${esc(d.doc_no)}</td><td>${esc(d.title)}<div class="muted small">${esc(d.doc_type)}${d.case_no ? " · " + esc(d.case_no) : ""}</div></td><td>${pill(d.status)}</td><td>${d.current_version || "-"}</td><td class="mono">${shortH(d.sha256)}</td><td>${d.block_index ?? "-"}</td><td><button class="btn s" data-id="${d.id}">Open</button></td></tr>`).join("") || `<tr><td colspan="7" class="muted">No documents</td></tr>`;
    document.querySelectorAll("[data-id]").forEach(b => b.onclick = () => docModal(+b.dataset.id)); };
  $("#q").oninput = draw; draw(); if ($("#up")) $("#up").onclick = uploadModal;
};

const ownershipFields = () => `<fieldset class="own"><legend>🛡 Ownership verification</legend>
  <div class="grid2"><div><label>Issued by (court / registrar / authority)</label><input name="issued_by" maxlength="120" placeholder="e.g. Sub-Registrar Office, Chennai"></div><div><label>Document / registration no.</label><input name="reference" maxlength="60" placeholder="e.g. REG/2024/118"></div></div>
  <label class="chk"><input type="checkbox" name="declare" value="1" required> <span>I declare that I lawfully hold the <b>original</b> of this document, that this file is a true and unaltered copy, and that this declaration is signed with my key and recorded permanently on the ledger.</span></label>
  <div class="grid2"><div><label>Confirm your password</label><input type="password" name="password" autocomplete="current-password" required></div>${S.user.otp_enabled ? `<div><label>Authenticator code</label><input name="otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required></div>` : ""}</div></fieldset>`;

async function uploadModal() {
  const cases = can("case") ? await api("/cases").catch(() => []) : [];
  const m = modal("Upload legal document", `<form id="uf"><label>File (PDF, image, Word, text)</label><input type="file" name="file" required>
  <label>Title</label><input name="title" required><label>Type</label><select name="doc_type"><option>General</option><option>Petition</option><option>Judgment</option><option>Sale Deed</option><option>Affidavit</option><option>Contract</option></select>
  <label>Link to case</label><select name="case_id"><option value="">- none -</option>${cases.map(c => `<option value="${c.id}">${esc(c.case_no)} - ${esc(c.title)}</option>`).join("")}</select>
  ${ownershipFields()}
  <p class="muted small">The file is then screened for forgery, hashed with SHA-256, encrypted into the vault, and the hash and your signed declaration are recorded on the blockchain.</p><div id="res"></div><button class="btn p">Verify, screen &amp; store</button></form>`);
  $("#uf").onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target); if (!f.get("case_id")) f.delete("case_id"); const btn = e.target.querySelector("button"); btn.disabled = true;
    try { const r = await api("/documents", { form: f, noAuthRedirect: true }); m.close(); chainSuccess(r); render(); }
    catch (er) { $("#res").innerHTML = `<div class="notice bad">${esc(er.message)}</div>${er.data?.screening ? screenHtml(er.data.screening) : ""}${er.data?.can_dispute ? `<p><button type="button" class="btn" id="dsp">This is my document - raise an ownership dispute</button></p>` : ""}`; btn.disabled = false;
      if ($("#dsp")) $("#dsp").onclick = () => { m.close(); disputeModal(f.get("file")); } } };
}
function disputeModal(file) {
  const m = modal("Raise an ownership dispute", `<form id="df"><p class="muted small">Someone has already registered this exact file. If you are its true holder, tell the registry why. An administrator reviews it and the dispute and the decision are both recorded on the ledger. The current registrant is not told your identity unless they are a party to the dispute.</p>
  <label>File: <b>${esc(file.name)}</b></label><label>Your statement (at least 20 characters)</label><textarea name="statement" rows="4" minlength="20" maxlength="2000" required placeholder="How you came to hold the original, registration numbers, etc."></textarea>
  <label class="chk"><input type="checkbox" name="declare" value="1" required> <span>I declare that this statement is true and that I hold the original; this is signed with my key.</span></label>
  <div class="grid2"><div><label>Confirm your password</label><input type="password" name="password" autocomplete="current-password" required></div>${S.user.otp_enabled ? `<div><label>Authenticator code</label><input name="otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required></div>` : ""}</div><div id="dres"></div><button class="btn p">Submit dispute</button></form>`);
  $("#df", m.el).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target); f.append("file", file);
    try { const r = await api("/disputes", { form: f, noAuthRedirect: true }); m.close(); toast(`Dispute ${r.ref} filed and recorded in block #${r.block_index}`); location.hash = "#/disputes"; }
    catch (er) { $("#dres", m.el).innerHTML = `<div class="notice bad">${esc(er.message)}</div>`; } };
}
VIEWS.disputes = async () => {
  const ds = await api("/disputes"), adm = S.user.role === "admin";
  main(`<div class="top"><h1>Ownership disputes</h1></div><div class="panel tw">${ds.length ? `<table><thead><tr><th>Ref</th><th>Status</th><th>Document</th><th>Statement</th><th>Filed</th><th></th></tr></thead><tbody>${ds.map(d => `<tr><td class="mono">${esc(d.ref)}</td><td>${pill(d.status)}</td><td>${d.doc_no ? `${esc(d.doc_no)}<div class="muted small">${esc(d.title || "")}</div><div class="muted small">claimant @${esc(d.claimant || "?")} vs owner @${esc(d.owner || "?")}</div>` : "-"}</td><td class="small">${esc(d.statement || "")}${d.decision_note ? `<div class="muted">Decision: ${esc(d.decision_note)}</div>` : ""}</td><td class="small">${esc(fmt(d.created_at))}</td><td>${adm && d.status === "Open" ? `<button class="btn s" data-k="${d.id}">Keep owner</button> <button class="btn s" data-t="${d.id}">Transfer</button>` : ""}</td></tr>`).join("")}</tbody></table>` : `<p class="muted" style="padding:14px">No disputes.</p>`}</div>`);
  const decide = (id, decision) => run(async () => { const note = prompt("Reason for the decision (recorded on the ledger):"); if (!note) return; await api(`/disputes/${id}/resolve`, { json: { decision, note } }); toast("Decision recorded on the ledger"); render(); });
  document.querySelectorAll("[data-k]").forEach(b => b.onclick = () => decide(b.dataset.k, "keep"));
  document.querySelectorAll("[data-t]").forEach(b => b.onclick = () => decide(b.dataset.t, "transfer"));
};
const screenHtml = s => s ? `<div class="notice ${s.verdict === "authentic" ? "ok" : s.verdict === "rejected" ? "bad" : "warn"}"><b>AI screening: ${esc(s.verdict)}</b> - match level ${s.match_level}%${s.findings.map(f => `<div class="finding">• ${esc(f.finding)}</div>`).join("")}<div class="small">${esc(s.engine)}</div></div>` : "";

async function docModal(id) {
  const d = await api("/documents/" + id); const staff = can("doc") && !isOrg();
  const m = modal(`${d.doc_no} - ${d.title}`, `<div class="row">${pill(d.status)}<span class="pill ${d.ownership_status === "verified" ? "ok" : d.ownership_status === "disputed" ? "bad" : ""}" title="Ownership is self-declared unless a registry administrator has verified the original">ownership: ${esc(d.ownership_status || "declared")}</span>${S.user.role === "admin" && d.ownership_status === "declared" ? `<button class="btn s" id="ov">Mark ownership verified</button>` : ""}<span class="muted small">v${d.current_version} · ${esc(d.doc_type)}</span></div>
  <dl class="kv" style="margin:12px 0"><dt>SHA-256</dt><dd class="mono">${esc(d.sha256)}</dd><dt>Content address</dt><dd class="mono">${esc(d.cid)}</dd><dt>Ledger block</dt><dd>#${d.block_index}</dd><dt>AI match level</dt><dd>${d.match_level ?? "-"}%</dd></dl>
  <div class="row noprint"><button class="btn" id="dl">Download</button><button class="btn" id="vf">Verify now</button><button class="btn" id="qr">QR code</button><button class="btn" id="pf">Proof package</button>${["admin", "member"].includes(S.user.role) ? `<button class="btn" id="dc">Disclose extract</button>` : ""}${can("ai") ? `<button class="btn" id="ai">AI assistant</button>` : ""}${staff ? `<button class="btn" id="nv">New version</button>` : ""}</div>
  <div id="out" style="margin-top:12px"></div><h3 style="margin-top:16px">Versions</h3><div class="tw"><table><thead><tr><th>v</th><th>File</th><th>SHA-256</th><th>Block</th><th>Uploaded</th></tr></thead><tbody>${d.versions.map(v => `<tr><td>${v.version}</td><td>${esc(v.filename)}</td><td class="mono">${shortH(v.sha256)}</td><td>${v.block_index}</td><td class="small">${esc(fmt(v.created_at))}</td></tr>`).join("")}</tbody></table></div>
  ${can("doc") && S.user.role !== "court" && (S.user.role === "admin" || S.user.role === "member") ? `<h3 style="margin-top:16px">Consent for sharing</h3><div id="cons"></div><div class="row"><select id="org" style="width:auto">${ORG.map(o => `<option value="${o}">${esc(ROLE_LABEL[o])}</option>`).join("")}</select><button class="btn s" id="gc">Grant consent</button></div>` : ""}`, true);
  const out = $("#out", m.el);
  $("#dl", m.el).onclick = () => run(async () => { saveBlob(await api(`/documents/${id}/download`, { blob: true }), d.versions[0].filename || d.doc_no); toast("Integrity verified against ledger - downloaded"); }).catch(() => { });
  $("#vf", m.el).onclick = () => run(async () => { const v = await api("/verify/" + d.doc_no); out.innerHTML = verdictHtml(v); });
  $("#qr", m.el).onclick = () => run(async () => {   // the QR holds the document's secret public reference, so it needs the session token (an <img src> cannot send one)
    const r = await fetch(`/api/documents/${id}/qr`, { headers: { Authorization: "Bearer " + S.token } }); if (!r.ok) throw new Error("could not load the QR code");
    out.innerHTML = `<div class="center"><img class="qrimg" alt="Verification QR code for ${esc(d.doc_no)}" src="${URL.createObjectURL(await r.blob())}"><div class="muted small">Scan to open the public verification page for ${esc(d.doc_no)}. Anyone with this code can verify the document, so share it only where you want that.</div></div>`; });
  $("#pf", m.el).onclick = () => run(() => downloadProof(d));
  if ($("#ov", m.el)) $("#ov", m.el).onclick = () => run(async () => { await api(`/documents/${id}/ownership/verify`, { method: "POST", json: {} }); toast("Ownership marked as verified on the ledger"); m.close(); docModal(id); });
  if ($("#dc", m.el)) $("#dc", m.el).onclick = () => disclosureModal(d);
  if ($("#ai", m.el)) $("#ai", m.el).onclick = () => assistant(d, out);
  if ($("#nv", m.el)) $("#nv", m.el).onclick = () => { const i = document.createElement("input"); i.type = "file"; i.onchange = () => {
    const vm = modal(`New version of ${d.doc_no}`, `<form id="vf"><p class="muted small">File: <b>${esc(i.files[0].name)}</b></p>${ownershipFields()}<div id="vres"></div><button class="btn p">Verify, screen &amp; store version</button></form>`);
    $("#vf", vm.el).onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target); f.append("file", i.files[0]);
      try { const r = await api(`/documents/${id}/versions`, { form: f, noAuthRedirect: true }); vm.close(); m.close(); chainSuccess({ ...r, doc_no: `${d.doc_no} v${r.version}` }); render(); }
      catch (er) { $("#vres", vm.el).innerHTML = `<div class="notice bad">${esc(er.message)}</div>${screenHtml(er.data?.screening)}`; } }; }; i.click(); };
  if ($("#cons", m.el)) { const drawC = () => $("#cons", m.el).innerHTML = d.consents.map(c => `<div class="row sp" style="margin:4px 0"><span>${esc(ROLE_LABEL[c.org_role])} ${pill(c.status)} <span class="muted small">block #${c.block_index}</span></span>${c.status === "active" ? `<button class="btn s d" data-rv="${c.id}">Revoke</button>` : ""}</div>`).join("") || `<div class="muted small">No consents granted</div>`; drawC();
    m.el.addEventListener("click", e => { const b = e.target.closest("[data-rv]"); if (b) run(async () => { await api("/consents/" + b.dataset.rv, { method: "DELETE" }); toast("Consent revoked on ledger"); m.close(); docModal(id); }); });
    $("#gc", m.el).onclick = () => run(async () => { await api(`/documents/${id}/consents`, { json: { org_role: $("#org", m.el).value } }); toast("Consent recorded on ledger"); m.close(); docModal(id); }); }
}
const verdictHtml = v => `<div class="notice ${v.authentic ? "ok" : "bad"}"><b>${v.authentic ? "✔ Authentic - hashes match the ledger" : "✖ Verification FAILED - " + esc(v.check?.reason || "tampering detected")}</b>
  <dl class="kv" style="margin-top:8px"><dt>Document</dt><dd>${esc(v.doc_no || "ref " + (v.public_ref || ""))} v${v.version}</dd><dt>Ledger hash</dt><dd class="mono">${esc(v.check?.sha256_chain || "")}</dd><dt>Recomputed</dt><dd class="mono">${esc(v.check?.sha256_computed || "-")}</dd><dt>Block</dt><dd>#${v.block_index} ${shortH(v.block_hash)}</dd><dt>Signature</dt><dd>${v.check?.signature_valid ? "valid" : "invalid"}</dd><dt>Chain integrity</dt><dd>${v.chain_valid ? "valid" : "BROKEN"}</dd></dl></div>`;

function assistant(d, out) {
  out.innerHTML = `<div class="panel"><div class="row"><label for="lg" class="small" style="margin:0">Language</label><select id="lg" style="width:auto"><option value="en">English</option><option value="ta">தமிழ் (Tamil)</option><option value="hi">हिन्दी (Hindi)</option></select><button class="btn s" data-a="summarize">Summarise</button><button class="btn s" data-a="explain">Explain legal terms</button></div>
  <div id="chatbox" style="margin-top:12px"></div><div id="ar" style="margin-top:10px"></div></div>`;
  out.querySelectorAll("[data-a]").forEach(b => b.onclick = () => run(async () => { $("#ar").innerHTML = `<span class="muted">Thinking…</span>`;
    const r = await api("/ai/assistant", { json: { doc_id: d.id, action: b.dataset.a, lang: $("#lg").value } });
    $("#ar").innerHTML = `<div style="white-space:pre-wrap">${esc(r.result)}</div>${r.note ? `<div class="notice warn">${esc(r.note)}</div>` : ""}<div class="muted small" style="margin-top:6px">${esc(r.engine)} · ${esc(r.disclaimer)}</div>`; }).catch(() => { $("#ar").innerHTML = ""; }));
  chatPanel(d, $("#chatbox"));
}

/* ---------------------------------------------------------------- evidence vault */
VIEWS.evidence = async () => {
  const ev = await api("/evidence");
  main(`<div class="panel" style="background:linear-gradient(90deg,var(--okbg),var(--panel));margin-bottom:14px"><h2>🔒 Evidence Vault</h2><div class="muted">Keys are stored as salted SHA-256 hashes. 3 wrong attempts lock an item for 30 seconds.</div></div>
  <div class="row noprint" style="margin-bottom:14px"><input id="q" placeholder="Search evidence…" style="flex:1"><button class="btn p" id="add">+ Add Evidence</button></div><div class="ev" id="grid"></div>`);
  const draw = () => { const q = $("#q").value.toLowerCase(); $("#grid").innerHTML = ev.filter(e => (e.name + e.ev_no + e.ev_type).toLowerCase().includes(q)).map(e => `<div class="card"><div class="row sp"><span class="ic">${e.locked ? "⏳" : "🔒"}</span>${pill(e.status)}</div><h3 style="margin-top:8px">${esc(e.name)}</h3><div class="muted small">${esc(e.ev_type)} · ${esc(e.case_no || "no case")}</div><div class="row sp" style="margin-top:10px"><span class="mono">${esc(e.ev_no)}</span><button class="btn s" data-e="${e.id}">Access →</button></div></div>`).join("") || `<div class="muted">No evidence items</div>`;
    document.querySelectorAll("[data-e]").forEach(b => b.onclick = () => evAccess(ev.find(x => x.id == b.dataset.e))); };
  $("#q").oninput = draw; draw(); $("#add").onclick = evAdd;
};
async function evAdd() {
  const cases = await api("/cases").catch(() => []);
  const m = modal("Add evidence", `<form id="ef"><label>Name</label><input name="name" required><label>Type</label><select name="ev_type"><option>Digital File</option><option>Document Evidence</option><option>Electronic Record</option><option>Physical Item (catalogue)</option></select>
  <label>Case</label><select name="case_id"><option value="">- none -</option>${cases.map(c => `<option value="${c.id}">${esc(c.case_no)} - ${esc(c.title)}</option>`).join("")}</select><label>Evidence key (4+ characters)</label><input name="key" type="password" minlength="4" required autocomplete="off">
  <label>Evidence file (optional)</label><input type="file" name="file"><p class="muted small">Remember the key - it cannot be recovered; only its salted hash is stored.</p><button class="btn p">Store in vault</button></form>`);
  $("#ef").onsubmit = e => { e.preventDefault(); run(async () => { const f = new FormData(e.target); if (!f.get("case_id")) f.delete("case_id"); if (!f.get("file").size) f.delete("file"); const r = await api("/evidence", { form: f }); toast(r.ev_no + " stored"); m.close(); render(); }); };
}
function evAccess(e) {
  const m = modal("Evidence Access - " + e.ev_no, `<form id="kf"><label>EV Key</label><input name="key" type="password" autocomplete="off" required><div id="r" style="margin-top:10px"></div><p><button class="btn p">Verify</button> <button type="button" class="btn" id="cu">Chain of custody</button></p></form>`);
  $("#cu").onclick = () => custodyModal(e);
  $("#kf").onsubmit = async ev => { ev.preventDefault(); try { const r = await api("/evidence/" + e.id + "/access", { json: { key: ev.target.key.value } });
    $("#r").innerHTML = `<div class="notice ${r.integrity === "TAMPERED" ? "bad" : "ok"}"><b>Access granted - ${esc(e.name)}</b><dl class="kv"><dt>Type</dt><dd>${esc(r.ev_type)}</dd><dt>File</dt><dd>${esc(r.file_name || "none")}</dd><dt>SHA-256</dt><dd class="mono">${esc(r.file_sha256 || "-")}</dd><dt>Integrity</dt><dd>${r.integrity ? pill(r.integrity) : "no file"}</dd><dt>Ledger block</dt><dd>#${r.block_index}</dd></dl>${r.download_token ? `<button type="button" class="btn s" id="evd">Download file</button>` : ""}</div>`;
    if ($("#evd")) $("#evd").onclick = () => run(async () => saveBlob(await api(`/evidence/${e.id}/file?t=${encodeURIComponent(r.download_token)}`, { blob: true }), r.file_name));
  } catch (er) { $("#r").innerHTML = `<div class="notice bad">${esc(er.message)}${er.data?.attempts_left !== undefined ? ` - ${er.data.attempts_left} attempt(s) left` : ""}${er.data?.retry_after ? ` - retry in ${er.data.retry_after}s` : ""}</div>`; if (er.status === 423) setTimeout(render, 500); } };
}

/* ---------------------------------------------------------------- cases & hearings */
VIEWS.cases = async () => {
  const cs = await api("/cases"); const w = ["admin", "member"].includes(S.user.role);
  main(`<div class="top"><h1>Case Papers</h1>${w ? `<button class="btn p" id="nc">+ Case</button>` : ""}</div><div class="panel tw"><table><thead><tr><th>No.</th><th>Title</th><th>Category</th><th>Status</th><th>Court</th><th>Docs</th><th></th></tr></thead><tbody>${cs.map(c => `<tr><td>${esc(c.case_no)}</td><td>${esc(c.title)}</td><td>${esc(c.category)}</td><td>${pill(c.status)}</td><td>${esc(c.court)}</td><td>${c.docs}</td><td><button class="btn s" data-c="${c.id}">Open</button></td></tr>`).join("") || `<tr><td colspan="7" class="muted">No cases</td></tr>`}</tbody></table></div>`);
  if (w) $("#nc").onclick = caseModal; document.querySelectorAll("[data-c]").forEach(b => b.onclick = () => caseDetail(+b.dataset.c, w));
};
function caseModal() {
  const m = modal("New case", `<form id="cf"><label>Title</label><input name="title" required><label>Category</label><select name="category"><option>Civil</option><option>Legal</option><option>Cyber</option><option>Criminal</option><option>Family</option></select><label>Court</label><input name="court"><p><button class="btn p">Create</button></p></form>`);
  $("#cf").onsubmit = e => { e.preventDefault(); run(async () => { const r = await api("/cases", { json: Object.fromEntries(new FormData(e.target)) }); toast(r.case_no + " created"); m.close(); location.hash = "#/cases"; render(); }); };
}
async function caseDetail(id, w) {
  const c = await api("/cases/" + id);
  w = w && (S.user.role === "admin" || c.created_by === S.user.id);      // the server enforces this too; the UI just hides what would be refused
  const m = modal(`${c.case_no} - ${c.title}`, `<div class="row">${pill(c.status)}<span class="muted">${esc(c.category)} · ${esc(c.court)}</span>${w ? `<select id="cs" style="width:auto">${["Active", "Pending", "Closed"].map(s => `<option ${s === c.status ? "selected" : ""}>${s}</option>`).join("")}</select>` : ""}</div>
  <h3 style="margin-top:14px">Hearings</h3>${c.hearings.map(h => `<div>${esc(h.hearing_date)} - ${esc(h.title)} ${pill(h.status)}</div>`).join("") || `<span class="muted">None</span>`}
  <h3 style="margin-top:14px">Linked documents</h3>${(c.documents || []).map(d => `<div>${esc(d.doc_no)} - ${esc(d.title)} ${pill(d.status)}</div>`).join("") || `<span class="muted">None</span>`}
  <h3 style="margin-top:14px">Linked evidence</h3>${(c.evidence || []).map(d => `<div>${esc(d.ev_no)} - ${esc(d.name)}</div>`).join("") || `<span class="muted">None</span>`}`, true);
  if ($("#cs", m.el)) $("#cs", m.el).onchange = e => run(async () => { await api("/cases/" + id, { method: "PATCH", json: { status: e.target.value } }); toast("Status updated"); });
}
VIEWS.hearings = async () => {
  const hs = await api("/hearings"); const w = ["admin", "member"].includes(S.user.role);
  main(`<div class="top"><h1>Hearings</h1>${w ? `<button class="btn p" id="nh">+ Hearing</button>` : ""}</div><div class="panel tw"><table><thead><tr><th>Date</th><th>Case</th><th>Title</th><th>Court</th><th>Status</th></tr></thead><tbody>${hs.map(h => `<tr><td>${esc(h.hearing_date)}</td><td>${esc(h.case_no)}</td><td>${esc(h.title)}</td><td>${esc(h.court)}</td><td>${pill(h.status)}</td></tr>`).join("") || `<tr><td colspan="5" class="muted">No hearings</td></tr>`}</tbody></table></div>`);
  if (w) $("#nh").onclick = async () => { const cs = await api("/cases"); const m = modal("Schedule hearing", `<form id="hf"><label>Case</label><select name="case_id">${cs.map(c => `<option value="${c.id}">${esc(c.case_no)} - ${esc(c.title)}</option>`).join("")}</select><label>Title</label><input name="title" required><label>Date &amp; time</label><input name="hearing_date" type="datetime-local" required><label>Court</label><input name="court"><p><button class="btn p">Schedule</button></p></form>`);
    $("#hf").onsubmit = e => { e.preventDefault(); run(async () => { await api("/hearings", { json: Object.fromEntries(new FormData(e.target)) }); toast("Hearing scheduled"); m.close(); render(); }); }; };
};

/* ---------------------------------------------------------------- sharing (consent flow) */
VIEWS.sharing = async () => {
  const rs = await api("/share/requests"); const org = isOrg(), adm = S.user.role === "admin";
  main(`<div class="top"><h1>Secure Sharing</h1>${org ? `<button class="btn p" id="rq">+ Request document</button>` : ""}</div>
  <div class="notice">Flow: organisation requests → owner's consent is checked <b>on the ledger</b> → administrator validates → organisation can access. Every step is a ledger transaction.</div>
  <div class="panel tw"><table><thead><tr><th>#</th><th>Document</th><th>Requester</th><th>Organisation</th><th>Status</th><th></th></tr></thead><tbody>${rs.map(r => `<tr><td>${r.id}</td><td>${esc(r.doc_no)} - ${esc(r.title)}<div class="muted small">${esc(r.reason)}</div></td><td>${esc(r.requester)}</td><td>${esc(ROLE_LABEL[r.org_role])}</td><td>${pill(r.status)}</td><td>${adm && ["pending", "consent_required"].includes(r.status) ? `<button class="btn s p" data-d="${r.id}" data-a="validate">Validate</button> <button class="btn s d" data-d="${r.id}" data-a="reject">Reject</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">No requests</td></tr>`}</tbody></table></div>`);
  document.querySelectorAll("[data-d]").forEach(b => b.onclick = () => run(async () => { const r = await api(`/share/requests/${b.dataset.d}/decide`, { json: { action: b.dataset.a } }); toast("Request " + r.status); render(); }));
  if (org) $("#rq").onclick = () => { const m = modal("Request document", `<form id="sf"><label>Document ID (e.g. DOC-001)</label><input name="doc_no" required><label>Reason</label><input name="reason"><p><button class="btn p">Send request</button></p></form>`);
    $("#sf").onsubmit = e => { e.preventDefault(); run(async () => { const r = await api("/share/requests", { json: Object.fromEntries(new FormData(e.target)) }); toast(r.status === "consent_required" ? "Owner consent required - request logged" : "Request sent to administrator"); m.close(); render(); }); }; };
};

/* ---------------------------------------------------------------- members */
VIEWS.members = async () => {
  const us = await api("/users");
  main(`<div class="top"><h1>Members</h1><button class="btn p" id="nu">+ Member</button></div><div class="panel tw"><table><thead><tr><th>User</th><th>Role</th><th>2FA</th><th>Active</th><th></th></tr></thead><tbody>${us.map(u => `<tr><td>${esc(u.full_name)}<div class="muted small">@${esc(u.username)}</div></td><td><select data-r="${u.id}" style="width:auto">${Object.entries(ROLE_LABEL).map(([k, v]) => `<option value="${k}" ${k === u.role ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></td><td>${u.otp_enabled ? pill("on") : "-"}</td><td><input type="checkbox" data-a="${u.id}" ${u.active ? "checked" : ""} style="width:auto" aria-label="Active"></td><td><button class="btn s" data-q="${u.id}">Issue QR</button> <button class="btn s" data-u="${u.id}">Unlock</button> <button class="btn s" data-x="${u.id}" ${u.id === S.user.id ? "disabled" : ""}>Reset</button></td></tr>`).join("")}</tbody></table></div>`);
  document.querySelectorAll("[data-r]").forEach(s => s.onchange = () => run(async () => { await api("/users/" + s.dataset.r, { method: "PATCH", json: { role: s.value } }); toast("Role updated"); }).then(render));
  document.querySelectorAll("[data-a]").forEach(s => s.onchange = () => run(async () => { await api("/users/" + s.dataset.a, { method: "PATCH", json: { active: s.checked } }); toast("Updated"); }).then(render));
  document.querySelectorAll("[data-u]").forEach(b => b.onclick = () => run(async () => { await api("/users/" + b.dataset.u, { method: "PATCH", json: { unlock: true } }); toast("Account unlocked"); }));
  document.querySelectorAll("[data-x]").forEach(b => b.onclick = () => run(async () => { if (!confirm("Reset this account? Their password is replaced, the authenticator is removed and every session is signed out.")) return;
    const r = await api(`/users/${b.dataset.x}/reset`, { method: "POST", json: {} });
    modal("Temporary password", `<div class="center"><p>Give this to <b>@${esc(r.username)}</b> through a trusted channel. It is shown once and must be changed at next sign-in.</p><p class="mono" style="font-size:1.2em;user-select:all">${esc(r.temporary_password)}</p></div>`); }));
  document.querySelectorAll("[data-q]").forEach(b => b.onclick = () => run(async () => { const q = await api(`/users/${b.dataset.q}/qr`, { method: "POST" });
    modal("Login QR (single use, 10 min)", `<div class="center"><img class="qrimg" alt="Login QR" src="data:image/png;base64,${q.qr_png_b64}"><p class="mono">${esc(q.token)}</p><p class="muted small">Expires ${esc(fmt(q.expires))}</p></div>`); }));
  $("#nu").onclick = () => { const m = modal("Add member", `<form id="nf"><label>Full name</label><input name="full_name" required><label>Username</label><input name="username" required pattern="[A-Za-z0-9_]{3,20}"><label>Role</label><select name="role">${Object.entries(ROLE_LABEL).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select><label>Temporary password</label><input name="password" type="password" minlength="8" required><p><button class="btn p">Create</button></p></form>`);
    $("#nf").onsubmit = e => { e.preventDefault(); run(async () => { await api("/users", { json: Object.fromEntries(new FormData(e.target)) }); toast("Member created"); m.close(); render(); }); }; };
};

/* ---------------------------------------------------------------- reports */
VIEWS.reports = async () => {
  const r = await api("/reports/summary");
  const bars = (t, o) => { const max = Math.max(1, ...Object.values(o)); return `<div class="panel bars"><h3>${t}</h3>${Object.entries(o).map(([k, v]) => `<div class="r"><span>${esc(k)}</span><div class="bar"><i style="width:${v / max * 100}%"></i></div><b>${v}</b></div>`).join("") || `<span class="muted">No data</span>`}</div>`; };
  main(`<div class="top"><div><h1>📊 Reports</h1><div class="muted">Live analytics across all modules</div></div><div class="row noprint"><button class="btn p" id="pr">Print</button><button class="btn" id="c1">CSV (cases)</button><button class="btn" id="c2">CSV (documents)</button></div></div>
  <div class="grid2">${bars("Documents by status", r.documents_by_status)}${bars("Cases by status", r.cases_by_status)}${bars("Hearings by status", r.hearings_by_status)}${bars("Cases by category", r.cases_by_category)}${bars("Evidence by status", r.evidence_by_status)}</div><p class="muted small">Generated ${esc(fmt(r.generated_at))} · ledger height ${r.chain_height}</p>`);
  $("#pr").onclick = () => window.print();
  $("#c1").onclick = () => run(async () => saveBlob(await api("/reports/cases.csv", { blob: true }), "cases.csv")); $("#c2").onclick = () => run(async () => saveBlob(await api("/reports/documents.csv", { blob: true }), "documents.csv"));
};

/* ---------------------------------------------------------------- activity log */
VIEWS.activity = async () => {
  const a = await api("/activity?limit=200");
  main(`<div class="top"><h1>Activity Log</h1><button class="btn" id="va">Verify log integrity</button></div><div id="vr"></div><div class="panel tw"><table><thead><tr><th>#</th><th>Time</th><th>User</th><th>Action</th><th>Detail</th><th>Row hash</th></tr></thead><tbody>${a.map(x => `<tr><td>${x.id}</td><td class="small">${esc(fmt(x.ts))}</td><td>${esc(x.username)}</td><td>${esc(x.action)}</td><td>${esc(x.detail)}</td><td class="mono">${shortH(x.hash)}</td></tr>`).join("")}</tbody></table></div>`);
  $("#va").onclick = () => run(async () => { const v = await api("/activity/verify"); $("#vr").innerHTML = `<div class="notice ${v.valid ? "ok" : "bad"}">${v.valid ? `✔ Hash chain intact across ${v.rows} log rows` : `✖ Log tampering detected: ` + v.errors.map(e => `row ${e.id} (${esc(e.error)})`).join("; ")}</div>`; });
};

/* ---------------------------------------------------------------- ledger explorer */
VIEWS.ledger = async () => {
  const c = await api("/chain?limit=30");
  main(`<div class="top"><div><h1>Blockchain Ledger</h1><div class="muted">SHA-256 hash-linked blocks · only hashes and metadata are stored on-chain</div></div><button class="btn p" id="vc">Validate entire chain</button></div><div id="vr"></div>
  <div class="muted small" style="margin-bottom:8px">Height ${c.height} · showing newest ${c.blocks.length}</div><div class="chain">${c.blocks.map(b => `<div class="block" id="b${b.index}"><div class="row sp"><b>Block #${b.index}</b><span class="muted small">${b.index ? new Date(b.timestamp * 1000).toLocaleString() : "genesis"} · nonce ${b.nonce} · difficulty ${b.difficulty}</span></div>
  <dl class="kv"><dt>Hash</dt><dd class="mono">${esc(b.hash)}</dd><dt>Previous</dt><dd class="mono">${esc(b.prev_hash)}</dd><dt>Merkle root</dt><dd class="mono">${esc(b.merkle_root)}</dd></dl>
  ${b.txs.map(t => `<div class="small" style="margin-top:6px"><span class="pill">${esc(t.type)}</span> ${esc(t.ref)} <span class="muted">by ${esc(t.actor)}</span>${t.data.sha256 ? `<div class="mono">sha256 ${esc(t.data.sha256)}</div>` : ""}</div>`).join("")}</div>`).join("")}</div>`);
  $("#vc").onclick = () => run(async () => { const v = await api("/chain/validate"); $("#vr").innerHTML = `<div class="notice ${v.valid ? "ok" : "bad"}">${v.valid ? `✔ Chain valid - ${v.height} blocks, every hash, link, Merkle root and proof-of-work re-verified` : `✖ Chain INVALID: ` + v.errors.map(e => `block ${e.block}: ${esc(e.error)}`).join("; ")}</div>`; v.errors.forEach(e => $("#b" + e.block)?.classList.add("bad")); });
};

/* ---------------------------------------------------------------- verification */
VIEWS.verify = async () => {
  main(`<div class="top"><h1>Verify a Document</h1></div><div class="grid2"><div class="panel"><h2>By document ID or reference</h2><form id="v1"><label>Document ID (yours) or verification reference (from a QR code)</label><input name="id" placeholder="DOC-001 or a1b2c3d4e5f6a7b8c9d0" required><p><button class="btn p">Verify</button></p></form></div>
  <div class="panel"><h2>By uploading the file you hold</h2><form id="v2"><label>File</label><input type="file" name="file" required><label>Claimed document reference (optional)</label><input name="doc_no" placeholder="verification reference"><p><button class="btn p">Check hash</button></p></form></div></div><div id="vr" style="margin-top:14px"></div>`);
  $("#v1").onsubmit = e => { e.preventDefault(); run(async () => { try { $("#vr").innerHTML = verdictHtml(await api("/verify/" + encodeURIComponent(e.target.id.value.trim()))); } catch (er) { $("#vr").innerHTML = `<div class="notice bad">${esc(er.message)}</div>`; } }); };
  $("#v2").onsubmit = e => { e.preventDefault(); run(async () => { const r = await api("/verify/upload", { form: new FormData(e.target) }); $("#vr").innerHTML = `<div class="notice ${r.authentic ? "ok" : "bad"}"><b>${r.authentic ? "✔ " : "✖ "}${esc(r.message)}</b><div class="mono" style="margin-top:6px">SHA-256 ${esc(r.sha256)}</div>${r.public_ref ? `<div>Matches version ${r.version} of the document with reference <a href="#/verify/${encodeURIComponent(r.public_ref)}" class="mono">${esc(r.public_ref)}</a></div>` : ""}</div>`; }); };
};
async function publicVerify(docNo, h) {   // QR target: works without signing in
  $("#app").innerHTML = `<div class="login"><div class="panel box"><div class="brand"><div class="logo">${scale()}</div>JusticeLedger verification</div><div id="vr" class="muted">Checking ${esc(docNo)} against the ledger…</div><p><a href="#/">${S.token ? "Open eVault" : "Sign in"}</a></p></div></div>`;
  try { $("#vr").innerHTML = verdictHtml(await api("/verify/" + encodeURIComponent(docNo) + (h ? "?h=" + encodeURIComponent(h) : ""), { noAuthRedirect: true })); } catch (e) { $("#vr").innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; }
}

/* ---------------------------------------------------------------- security (OTP) & settings */
VIEWS.security = async () => {
  const u = S.user;
  main(`<div class="top"><h1>My Security</h1></div><div class="panel"><h2>One-time password (OTP) login</h2><p>Status: ${u.otp_enabled ? pill("enabled") : "not enabled"}</p><button class="btn p" id="so">${u.otp_enabled ? "Re-enrol authenticator" : "Set up authenticator app"}</button><div id="ob"></div></div>
  <div class="panel" style="margin-top:14px" id="pkp"></div>
  <div class="panel" style="margin-top:14px"><h2>My data</h2><p class="muted">Download everything this system holds about your account (profile, documents you own, activity, consents).</p><button class="btn" id="mx">Export my data (JSON)</button></div>`);
  passkeyPanel($("#pkp"));
  $("#mx").onclick = () => run(async () => saveBlob(new Blob([JSON.stringify(await api("/me/export"), null, 2)], { type: "application/json" }), "my-justice-ledger-data.json"));
  $("#so").onclick = () => run(async () => { const su = await askPassword("Confirm it's you", "Changing your authenticator is a sensitive action, so please re-enter your password.", !!S.user.otp_enabled); if (!su) return;
    const s = await api("/auth/otp/setup", { json: su });
    $("#ob").innerHTML = `<div class="center"><img class="qrimg" alt="OTP setup QR" src="data:image/png;base64,${s.qr_png_b64}"><p class="mono">${esc(s.secret)}</p></div><form id="of"><label>Enter the 6-digit code to confirm</label><input name="code" inputmode="numeric" maxlength="6" required><p><button class="btn p">Enable OTP</button></p></form>`;
    $("#of").onsubmit = e => { e.preventDefault(); run(async () => { await api("/auth/otp/enable", { json: { code: e.target.code.value } }); S.user.otp_enabled = 1; toast("OTP enabled"); render(); }); }; });
};
VIEWS.settings = async () => {
  const s = await api("/settings"); const L = { pow_difficulty: "Proof-of-work difficulty (hex zeros)", rate_limit_per_min: "Rate limit: requests/min per IP on login & verify (0 = off)", evidence_max_attempts: "Evidence: wrong keys before lock", evidence_lock_seconds: "Evidence: lock seconds", login_max_attempts: "Login: failures before lock", login_lock_seconds: "Login: lock seconds", ai_reject_threshold: "AI: reject at forgery risk ≥", token_ttl_minutes: "Session length (minutes)" };
  main(`<div class="top"><h1>Settings</h1></div><div class="panel"><form id="sf">${Object.entries(L).map(([k, t]) => `<label for="${k}">${esc(t)}</label><input id="${k}" name="${k}" type="number" min="0" value="${esc(s[k])}">`).join("")}<p><button class="btn p">Save</button></p></form></div>`);
  $("#sf").onsubmit = e => { e.preventDefault(); run(async () => { await api("/settings", { method: "PUT", json: Object.fromEntries(new FormData(e.target)) }); toast("Settings saved"); }); };
};

document.addEventListener("DOMContentLoaded", render);   // extras.js (loaded next) extends NAV/VIEWS first

/* Government logo: if the file static/img/tn-logo.png exists it replaces the default icon top-left (CSS class .has-logo) */
fetch("/api/branding").then(r => r.json()).then(b => { if (!b.logo) return; const i = new Image(); i.onload = () => document.body.classList.add("has-logo"); i.src = "/img/tn-logo.png"; }).catch(() => { });
