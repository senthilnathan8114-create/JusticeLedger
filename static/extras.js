/* Justice Ledger - extension views (search, network, keys, contracts, integrations, proof tools, feedback, passkeys).
   Loaded after app.js and shares its globals ($, esc, api, run, modal, main, toast, pill, shortH, saveBlob, S, NAV, VIEWS). All dynamic text goes through esc(). */
"use strict";
const isAdmin = () => S.user?.role === "admin";
const jsonBlob = o => new Blob([JSON.stringify(o, null, 2)], { type: "application/json" });
const notice = (cls, html) => `<div class="notice ${cls}">${html}</div>`;
const checksHtml = r => `<div class="notice ${r.valid ? "ok" : "bad"}"><b>${r.valid ? "✔ VALID" : "✖ INVALID"}</b>${r.trust_note ? `<div class="small">${esc(r.trust_note)}</div>` : ""}<ul class="checks">${r.checks.map(c => `<li>${c.ok ? "✔" : "✖"} ${esc(c.check)}${c.detail ? ` <span class="muted small">(${esc(c.detail)})</span>` : ""}</li>`).join("")}</ul></div>`;
const secretModal = (title, warn, rows, filename, payload) => {   // one-time secrets: shown once, can be saved to a file
  const m = modal(title, `${notice("warn", esc(warn))}${rows.map(([k, v]) => `<label>${esc(k)}</label><div class="mono secret">${esc(v)}</div>`).join("")}<p><button class="btn p" id="sv">Save as file</button></p>`);
  $("#sv", m.el).onclick = () => saveBlob(jsonBlob(payload), filename);
};

/* ---- navigation */
(() => {
  const at = NAV.findIndex(n => n[0] === "settings");
  NAV.splice(at, 0,
    ["search", "Smart Search", () => true], ["proofcheck", "Verify Proof File", () => true], ["contracts", "Smart Contracts", () => true],
    ["network", "Network Nodes", () => isAdmin()], ["keys", "Key Management", () => isAdmin()], ["integrations", "Integrations", () => isAdmin()],
    ["feedback", "Pilot Feedback", () => true]);
})();

/* ---- smart search */
VIEWS.search = async () => {
  main(`<div class="top"><div><h1>Smart Search</h1><div class="muted">Finds related legal terms, not only exact words (e.g. "property dispute" also finds land, deed, plot). Tamil and Hindi legal words are understood.</div></div></div>
  <div class="panel"><form id="sf" class="row"><input id="sq" placeholder="Search documents, cases, evidence…" style="flex:1" aria-label="Search query" required minlength="2"><button class="btn p">Search</button></form><div id="sr" style="margin-top:12px"></div></div>`);
  $("#sf").onsubmit = e => { e.preventDefault(); run(async () => {
    const r = await api("/search?q=" + encodeURIComponent($("#sq").value));
    $("#sr").innerHTML = (r.results.map(x => `<div class="hit"><div class="row sp"><span><span class="pill">${esc(x.kind)}</span> <b>${esc(x.ref)}</b> ${esc(x.title)} ${pill(x.status)}</span><span class="muted small">relevance ${esc(x.score)}</span></div>
      <div class="small">${esc(x.snippet || "")}</div><div class="muted small">matched: ${x.matched.map(esc).join(", ") || "-"}</div>${x.kind === "document" ? `<button class="btn s" data-d="${x.id}">Open</button>` : ""}</div>`).join("") || `<span class="muted">No matches</span>`)
      + `<div class="muted small" style="margin-top:8px">Method: ${esc(r.method)}. Only records you are allowed to see are searched.</div>`;
    document.querySelectorAll("[data-d]").forEach(b => b.onclick = () => docModal(+b.dataset.d)); }); };
};

/* ---- proof package + selective disclosure */
async function downloadProof(d) {
  const p = await api(`/documents/${d.id}/proof`);
  saveBlob(jsonBlob(p), `${d.doc_no}-proof.json`);
  toast("Proof package saved - anyone can verify it offline with verify_package.py");
}
async function disclosureModal(d) {
  const c = await api(`/documents/${d.id}/chunks`).catch(e => { toast(e.message); return null; });
  if (!c) return;
  const m = modal(`Disclose extract - ${c.doc_no} v${c.version}`, `<p class="muted small">Pick only the lines the recipient may see. The package proves those lines belong to the registered document (their hashes lead up to the on-chain root <span class="mono">${esc(c.content_root.slice(0, 16))}…</span>) without revealing any other line. The disclosure is itself recorded on the ledger.</p>
  <div class="chunks">${c.chunks.map(x => `<label class="chk"><input type="checkbox" data-i="${x.index}" style="width:auto"> <span class="mono small">${x.index}</span> ${esc(x.text)}</label>`).join("")}</div>
  <label>Recipient</label><input id="rc" placeholder="e.g. Registrar, Sub-Registry Office"><label>Purpose</label><input id="pu" placeholder="e.g. title verification"><p><button class="btn p" id="go">Create disclosure package</button></p><div id="dr"></div>`, true);
  $("#go", m.el).onclick = () => run(async () => {
    const reveal = [...m.el.querySelectorAll("[data-i]:checked")].map(x => +x.dataset.i);
    if (!reveal.length) return toast("Select at least one line");
    const r = await api(`/documents/${d.id}/disclose`, { json: { reveal, recipient: $("#rc", m.el).value, purpose: $("#pu", m.el).value } });
    saveBlob(jsonBlob(r), `${r.doc_no}-disclosure.json`);
    $("#dr", m.el).innerHTML = notice("ok", `Package saved. ${r.revealed.length} of ${r.chunk_count} lines revealed; recorded in block #${r.disclosure_block}.`);
  });
}
VIEWS.proofcheck = async () => {
  main(`<div class="top"><div><h1>Verify Proof File</h1><div class="muted">Check a proof package or a redacted-extract package issued by a Justice Ledger node. For a check that needs no server at all, use <code>python verify_package.py</code>.</div></div></div>
  <div class="panel"><form id="pc"><label>Package (.json)</label><input type="file" name="pkg" accept=".json,application/json" required><p class="muted small">The check runs against this node's own validator list.</p><button class="btn p">Verify</button></form><div id="pr" style="margin-top:12px"></div></div>`);
  $("#pc").onsubmit = e => { e.preventDefault(); run(async () => {
    let pkg; try { pkg = JSON.parse(await e.target.pkg.files[0].text()); } catch (x) { return toast("That file is not valid JSON"); }
    const r = pkg.format === "jl-disclosure-v1" ? await api("/verify/disclosure", { json: { package: pkg } }) : await api("/verify/package", { json: { package: pkg } });
    $("#pr").innerHTML = checksHtml(r) + ((r.revealed_lines || []).length ? `<h3>Revealed lines</h3>${r.revealed_lines.map(l => `<div><span class="mono small">${l.index}</span> ${esc(l.text)}</div>`).join("")}` : ""); }); };
};

/* ---- evidence chain of custody */
async function custodyModal(ev) {
  const c = await api(`/evidence/${ev.id}/custody`);
  const w = ["admin", "member"].includes(S.user.role);
  const m = modal(`Chain of custody - ${c.ev_no}`, `${notice(c.continuous ? "ok" : "bad", c.continuous ? "✔ Unbroken: every hand-over starts where the previous one ended (read from the blockchain)." : "✖ Chain is empty or has a gap.")}
  <div class="tw"><table><thead><tr><th>Block</th><th>Action</th><th>From</th><th>To</th><th>Note</th></tr></thead><tbody>${c.history.map(h => `<tr><td>#${h.block_index}</td><td>${esc(h.action)}</td><td>${esc(h.from || "-")}</td><td>${esc(h.to)}</td><td>${esc(h.note || "")}</td></tr>`).join("")}</tbody></table></div>
  <p>Current custodian: <b>${esc(c.current_custodian || "-")}</b></p>
  ${w ? `<form id="ct"><label>Hand over to (username)</label><input name="to_username" required><label>Note</label><input name="note"><p><button class="btn p">Record hand-over on ledger</button></p></form>` : ""}`, true);
  if (w) $("#ct", m.el).onsubmit = e => { e.preventDefault(); run(async () => { const r = await api(`/evidence/${ev.id}/custody`, { json: Object.fromEntries(new FormData(e.target)) }); toast(`Hand-over recorded in block #${r.block_index}`); m.close(); custodyModal(ev); }); };
}

/* ---- smart contracts */
VIEWS.contracts = async () => {
  const [cs, ex] = await Promise.all([api("/contracts"), api("/contracts/executions")]);
  const orgs = ["court", "police", "registry", "legal_service"];
  main(`<div class="top"><div><h1>Smart Contracts</h1><div class="muted">Sharing rules whose code fingerprint and settings are stored on the blockchain. Every decision is recorded and can be re-run by anyone.</div></div></div>
  ${cs.map(c => `<div class="panel" style="margin-bottom:14px"><div class="row sp"><h2>${esc(c.name)} <span class="muted small">v${c.version}</span></h2>${c.deployed ? (c.code_matches_deployment ? pill("code matches chain") : `<span class="pill bad">CODE CHANGED SINCE DEPLOYMENT</span>`) : pill("not deployed")}</div>
    <dl class="kv"><dt>Code hash (now)</dt><dd class="mono">${esc(c.source_hash_now)}</dd>${c.deployed ? `<dt>Deployed in block</dt><dd>#${c.deployed.block_index}</dd><dt>Settings</dt><dd class="mono">${esc(JSON.stringify(c.deployed.params))}</dd>` : ""}</dl>
    ${isAdmin() ? `<h3>Deploy new settings</h3><form id="cf"><div class="row">${orgs.map(o => `<label class="chk"><input type="checkbox" name="o_${o}" ${!c.deployed || c.deployed.params.allowed_orgs.includes(o) ? "checked" : ""} style="width:auto"> ${esc(ROLE_LABEL[o])}</label>`).join("")}</div>
      <div class="row"><label class="chk"><input type="checkbox" name="auto" ${c.deployed?.params.auto_approve ? "checked" : ""} style="width:auto"> Auto-approve when all conditions pass</label></div>
      <div class="grid2"><div><label>Approvals required (1-5)</label><input name="req" type="number" min="1" max="5" value="${esc(c.deployed?.params.required_approvals ?? 1)}"></div><div><label>Consent expires after (days, 0 = never)</label><input name="ttl" type="number" min="0" max="3650" value="${esc(c.deployed?.params.consent_ttl_days ?? 0)}"></div></div>
      <label>Max requests per day</label><input name="max" type="number" min="1" max="10000" value="${esc(c.deployed?.params.max_requests_per_day ?? 50)}"><p><button class="btn p">Deploy to blockchain</button></p></form>` : ""}
    ${c.history.length ? `<h3>Deployment history</h3>${c.history.map(h => `<div class="small">block #${h.block} by ${esc(h.by)} <span class="mono">${esc(JSON.stringify(h.params))}</span></div>`).join("")}` : ""}</div>`).join("")}
  <div class="panel"><div class="row sp"><h2>Recorded decisions</h2>${ex.executions.length ? (ex.all_replays_match ? pill("all re-run identically") : `<span class="pill bad">REPLAY MISMATCH</span>`) : ""}</div>
  <div class="tw"><table><thead><tr><th>Block</th><th>Decision</th><th>Reason</th><th>Re-run</th></tr></thead><tbody>${ex.executions.map(e => `<tr><td>#${e.block_index}</td><td>${pill(e.decision)}</td><td>${esc(e.reason)}</td><td>${e.replay_ok ? "✔" : "✖ " + esc(e.problem || "")}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">No decisions yet - they appear when an organisation requests a shared document.</td></tr>`}</tbody></table></div></div>`);
  const f = $("#cf"); if (f) f.onsubmit = e => { e.preventDefault(); run(async () => { const v = Object.fromEntries(new FormData(e.target));
    const r = await api("/contracts", { json: { name: "SHARE_POLICY", params: { allowed_orgs: orgs.filter(o => v["o_" + o]), auto_approve: !!v.auto, required_approvals: +v.req, consent_ttl_days: +v.ttl, max_requests_per_day: +v.max } } });
    toast(`Deployed in block #${r.contract_block}`); render(); }); };
};

/* ---- network nodes (admin) */
VIEWS.network = async () => {
  const [info, peers, aud] = await Promise.all([api("/node/info"), api("/node/peers"), api("/node/audit")]);
  const st = {}; (aud.peers || []).forEach(p => st[p.peer] = p);
  main(`<div class="top"><div><h1>Network Nodes</h1><div class="muted">Each institution runs its own node. Blocks are signed by authorised validators and copied to every peer, so no single database can quietly rewrite history.</div></div></div>
  <div class="panel"><h2>This node</h2><dl class="kv"><dt>Name</dt><dd>${esc(info.name)}</dd><dt>Network</dt><dd>${esc(info.network)}</dd><dt>Node ID</dt><dd class="mono">${esc(info.node_id)}</dd><dt>Height</dt><dd>${info.height}</dd><dt>Head</dt><dd class="mono">${esc(info.head_hash)}</dd><dt>Role</dt><dd>${info.is_validator ? pill("validator") : pill("read-only")}</dd></dl>
  <h3>Authorised validators</h3>${info.validators.map(v => `<div class="small"><b>${esc(v.name || "-")}</b> <span class="mono">${esc(v.node_id)}</span></div>`).join("")}
  <form id="av" class="row" style="margin-top:10px"><input name="node_id" placeholder="64-hex node ID of the new validator" style="flex:1;min-width:260px" required><input name="name" placeholder="Name" style="width:160px"><button class="btn">Authorise validator</button></form></div>
  <div class="panel" style="margin-top:14px"><div class="row sp"><h2>Peers</h2><div class="row"><button class="btn" id="ad">Run audit</button><button class="btn" id="hl">Heal from majority</button></div></div>
  <div class="tw"><table><thead><tr><th>Name</th><th>URL</th><th>Audit</th><th></th></tr></thead><tbody>${peers.map(p => { const a = st[p.url]; return `<tr><td>${esc(p.name)}</td><td class="mono small">${esc(p.url)}</td><td>${a ? pill(a.status) + (a.first_divergence != null ? ` <span class="small">first difference at block #${a.first_divergence}</span>` : "") : "-"}</td><td><button class="btn s d" data-rm="${p.id}">Remove</button></td></tr>`; }).join("") || `<tr><td colspan="4" class="muted">No peers yet</td></tr>`}</tbody></table></div>
  <form id="ap" class="row" style="margin-top:10px"><input name="url" placeholder="https://registry-node.example" style="flex:1;min-width:240px" required><input name="name" placeholder="Name" style="width:160px"><button class="btn p">Add peer</button></form><div id="no" style="margin-top:10px"></div></div>
  <div class="notice warn" style="margin-top:14px">Trust model: proof-of-authority. History can be rewritten only if a <b>majority</b> of validators collude - this is not Byzantine-fault-tolerant consensus.</div>`);
  $("#ap").onsubmit = e => { e.preventDefault(); run(async () => { await api("/node/peers", { json: Object.fromEntries(new FormData(e.target)) }); toast("Peer added"); render(); }); };
  $("#av").onsubmit = e => { e.preventDefault(); run(async () => { const r = await api("/node/validators", { json: Object.fromEntries(new FormData(e.target)) }); toast(`Validator authorised in block #${r.block_index}`); render(); }); };
  document.querySelectorAll("[data-rm]").forEach(b => b.onclick = () => run(async () => { await api("/node/peers/" + b.dataset.rm, { method: "DELETE" }); render(); }));
  $("#ad").onclick = () => render();
  $("#hl").onclick = () => run(async () => { if (!await confirmBox("Heal from majority?", "This node will <b>discard its own ledger copy</b> where it differs from the majority of trusted peers and adopt theirs. Use it only if this node is the one that is damaged.", "Heal this node")) return; const r = await api("/node/heal", { method: "POST" }); $("#no").innerHTML = notice(r.action === "conflict" ? "bad" : "ok", `<b>${esc(r.action)}</b> ${esc(r.reason || "")}`); });
};

/* ---- key management (admin) */
VIEWS.keys = async () => {
  const k = await api("/keys/status");
  main(`<div class="top"><div><h1>Key Management</h1><div class="muted">Every file has its own data key, which is wrapped by a versioned master key. Rotating the master key never changes a file's address or hash.</div></div></div>
  <div class="panel"><dl class="kv"><dt>Current master key</dt><dd>version ${k.current_version}</dd><dt>Commitment</dt><dd class="mono">${esc(k.commitment)}</dd><dt>Storage backend</dt><dd>${esc(k.storage_backend)}</dd><dt>Versions in use (files)</dt><dd>${esc(k.vault_files_use_versions.join(", ") || "-")}</dd><dt>Versions in use (sealed data)</dt><dd>${esc(k.search_index_uses_versions.join(", ") || "-")}</dd></dl>
  <h3>Rotate master key</h3><form id="kr" class="row"><input name="password" type="password" placeholder="Confirm your password" required autocomplete="current-password"><button class="btn p">Rotate now</button></form>
  <h3 style="margin-top:16px">Split key into recovery shares (Shamir)</h3><p class="muted small">Any <i>threshold</i> custodians together can rebuild the key with <code>python keytool.py recover</code>; fewer learn nothing. Shares are shown once.</p>
  <form id="ks" class="row"><label class="small" style="margin:0">Shares</label><input name="shares" type="number" min="2" max="10" value="5" style="width:80px"><label class="small" style="margin:0">Threshold</label><input name="threshold" type="number" min="2" max="10" value="3" style="width:80px"><input name="password" type="password" placeholder="Confirm your password" required autocomplete="current-password"><button class="btn">Issue shares</button></form><div id="ko" style="margin-top:10px"></div></div>
  <div class="panel" style="margin-top:14px"><h2>Rotation history (from the blockchain)</h2>${k.history.map(h => `<div class="small">block #${h.block}: version ${esc(h.from)} → ${esc(h.to)}, ${esc(h.rewrapped_files)} file key(s) re-wrapped</div>`).join("") || `<span class="muted">No rotations yet</span>`}</div>
  <div class="notice warn" style="margin-top:14px">The master key lives in a file on the server. For production, hold it in an HSM / cloud KMS - that integration is not included in this prototype.</div>`);
  $("#kr").onsubmit = e => { e.preventDefault(); run(async () => { if (!await confirmBox("Rotate the master key?", "A new master key version is created and every stored document key is re-wrapped under it. This is recorded on the ledger and cannot be undone. Make sure your recovery shares are up to date.", "Rotate now")) return; const r = await api("/keys/rotate", { json: { password: e.target.password.value } }); toast(`Rotated v${r.old_version} → v${r.new_version}; block #${r.block_index}`); render(); }); };
  $("#ks").onsubmit = e => { e.preventDefault(); run(async () => { const v = Object.fromEntries(new FormData(e.target));
    const r = await api("/keys/shares", { json: { shares: +v.shares, threshold: +v.threshold, password: v.password } });
    secretModal("Recovery shares", r.warning, r.shares.map((s, i) => [`Share ${i + 1} of ${r.shares.length} (any ${r.threshold} recover the key)`, typeof s === "string" ? s : JSON.stringify(s)]), "key-shares.json", r);
    $("#ko").innerHTML = notice("ok", `Recorded on the ledger in block #${r.block_index}`); }); };
};

/* ---- integrations (admin) */
VIEWS.integrations = async () => {
  const [keys, hooks] = await Promise.all([api("/interop/keys"), api("/interop/webhooks")]);
  const EV = ["document.registered", "document.rejected", "case.created", "share.decided", "tamper.detected"];
  main(`<div class="top"><div><h1>Integrations</h1><div class="muted">Let an e-filing or case-management system file documents and receive events. Create an account with the <b>E-filing system</b> role under Members first.</div></div></div>
  <div class="panel"><h2>API keys</h2><div class="tw"><table><thead><tr><th>Name</th><th>Account</th><th>Status</th><th></th></tr></thead><tbody>${keys.map(k => `<tr><td>${esc(k.name)}</td><td>${esc(k.username)}</td><td>${pill(k.active ? "active" : "rejected")}</td><td>${k.active ? `<button class="btn s d" data-rk="${k.id}">Revoke</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">No keys</td></tr>`}</tbody></table></div>
  <form id="nk" class="row" style="margin-top:10px"><input name="username" placeholder="E-filing account username" required><input name="name" placeholder="Label (optional)"><button class="btn p">Create API key</button></form></div>
  <div class="panel" style="margin-top:14px"><h2>Webhooks</h2><div class="tw"><table><thead><tr><th>URL</th><th>Events</th><th></th></tr></thead><tbody>${hooks.map(h => `<tr><td class="mono small">${esc(h.url)}</td><td class="small">${h.events.map(esc).join(", ")}</td><td><button class="btn s" data-wt="${h.id}">Test</button> <button class="btn s d" data-wd="${h.id}">Delete</button></td></tr>`).join("") || `<tr><td colspan="3" class="muted">No webhooks</td></tr>`}</tbody></table></div>
  <form id="nw"><label>Endpoint URL (https)</label><input name="url" type="url" required placeholder="https://efiling.example/hooks/jl"><div class="row">${EV.map(e => `<label class="chk"><input type="checkbox" name="${e}" checked style="width:auto"> ${esc(e)}</label>`).join("")}</div><p><button class="btn p">Add webhook</button></p></form>
  <p class="muted small">Deliveries are signed: <code>X-JL-Signature = HMAC-SHA256(secret, timestamp + "." + body)</code>. Receivers should reject old timestamps.</p></div>`);
  $("#nk").onsubmit = e => { e.preventDefault(); run(async () => { const r = await api("/interop/keys", { json: Object.fromEntries(new FormData(e.target)) });
    secretModal("API key created", r.warning, [["Account", r.username], ["X-API-Key", r.api_key]], "api-key.json", r); render(); }); };
  $("#nw").onsubmit = e => { e.preventDefault(); run(async () => { const f = Object.fromEntries(new FormData(e.target)); const r = await api("/interop/webhooks", { json: { url: f.url, events: EV.filter(x => f[x]) } });
    secretModal("Webhook added", r.warning, [["Signing secret", r.secret]], "webhook-secret.json", r); render(); }); };
  document.querySelectorAll("[data-rk]").forEach(b => b.onclick = () => run(async () => { await api("/interop/keys/" + b.dataset.rk, { method: "DELETE" }); render(); }));
  document.querySelectorAll("[data-wd]").forEach(b => b.onclick = () => run(async () => { await api("/interop/webhooks/" + b.dataset.wd, { method: "DELETE" }); render(); }));
  document.querySelectorAll("[data-wt]").forEach(b => b.onclick = () => run(async () => { await api(`/interop/webhooks/${b.dataset.wt}/test`, { method: "POST" }); toast("Test event delivered"); }));
};

/* ---- pilot feedback (System Usability Scale) */
VIEWS.feedback = async () => {
  const q = (await api("/feedback/questions")).questions;
  const sum = ["admin", "member"].includes(S.user.role) ? await api("/feedback/summary").catch(() => null) : null;
  main(`<div class="top"><div><h1>Pilot Feedback</h1><div class="muted">Ten quick questions (System Usability Scale). Your answers help judge whether the system is usable for real court staff and advocates.</div></div></div>
  <div class="panel"><form id="fb">${q.map((t, i) => `<fieldset class="sus"><legend>${i + 1}. ${esc(t)}</legend><div class="row">${[1, 2, 3, 4, 5].map(n => `<label class="chk"><input type="radio" name="q${i}" value="${n}" required style="width:auto" aria-label="${n}"> ${n}</label>`).join("")}<span class="muted small">1 = strongly disagree · 5 = strongly agree</span></div></fieldset>`).join("")}
  <label for="cm">Comments (optional)</label><textarea id="cm" name="comments" rows="3" maxlength="1000"></textarea><p><button class="btn p">Submit</button></p></form><div id="fr"></div></div>
  ${sum ? `<div class="panel" style="margin-top:14px"><h2>Results so far</h2>${sum.responses ? `<dl class="kv"><dt>Responses</dt><dd>${sum.responses}</dd><dt>Mean SUS</dt><dd>${esc(sum.sus_mean)} (${esc(sum.interpretation)})</dd><dt>Median / range</dt><dd>${esc(sum.sus_median)} / ${esc(sum.sus_min)}-${esc(sum.sus_max)}</dd></dl>` : `<span class="muted">No responses yet</span>`}<div class="muted small">${esc(sum.caution)}</div></div>` : ""}`);
  $("#fb").onsubmit = e => { e.preventDefault(); run(async () => {
    const f = new FormData(e.target); const r = await api("/feedback", { json: { answers: q.map((_, i) => +f.get("q" + i)), comments: f.get("comments") } });
    $("#fr").innerHTML = notice("ok", `Thank you. Your SUS score: <b>${esc(r.sus_score)}</b> / 100 (68 is the usual average).`); e.target.reset(); }); };
};

/* ---- passkeys (WebAuthn) */
const b64u = {
  dec: s => { s = s.replace(/-/g, "+").replace(/_/g, "/"); s += "=".repeat((4 - s.length % 4) % 4); return Uint8Array.from(atob(s), c => c.charCodeAt(0)).buffer; },
  enc: b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
};
async function passkeyRegister(label) {
  const su = await askPassword("Confirm it's you", "Adding a passkey is a sensitive action, so please re-enter your password."); if (!su) throw Object.assign(new Error("cancelled"), { name: "NotAllowedError" });
  const { challenge_id, options: o } = await api("/auth/webauthn/register/options", { json: su });
  o.challenge = b64u.dec(o.challenge); o.user.id = b64u.dec(o.user.id);
  o.excludeCredentials = (o.excludeCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }));
  const c = await navigator.credentials.create({ publicKey: o });
  const r = c.response;
  return api("/auth/webauthn/register/verify", { json: { challenge_id, label, credential: { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment,
    response: { clientDataJSON: b64u.enc(r.clientDataJSON), attestationObject: b64u.enc(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] }, clientExtensionResults: c.getClientExtensionResults() } } });
}
async function passkeyLogin(username) {
  if (!username) throw new Error("Type your username first");
  const { challenge_id, options: o } = await api("/auth/webauthn/login/options", { json: { username }, noAuthRedirect: true });
  o.challenge = b64u.dec(o.challenge); o.allowCredentials = (o.allowCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }));
  let c; try { c = await navigator.credentials.get({ publicKey: o }); } catch (e) { throw new Error("Passkey sign-in was cancelled or failed"); }
  const r = c.response;
  return api("/auth/webauthn/login/verify", { noAuthRedirect: true, json: { challenge_id, credential: { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment,
    response: { clientDataJSON: b64u.enc(r.clientDataJSON), authenticatorData: b64u.enc(r.authenticatorData), signature: b64u.enc(r.signature), userHandle: r.userHandle ? b64u.enc(r.userHandle) : null }, clientExtensionResults: c.getClientExtensionResults() } } });
}
async function passkeyPanel(el) {
  const supported = !!window.PublicKeyCredential;
  const list = supported ? await api("/auth/webauthn/credentials") : [];
  el.innerHTML = `<h2>Passkeys (fingerprint / face / device PIN)</h2><p class="muted">Sign in with the biometric or PIN your device already uses. The server stores only a public key; your fingerprint never leaves the device. Needs HTTPS (or localhost).</p>
  ${supported ? `${list.map(c => `<div class="row sp" style="margin:6px 0"><span>${esc(c.label)} <span class="muted small">added ${esc(c.created_at.slice(0, 10))}</span></span><button class="btn s d" data-pk="${c.id}">Remove</button></div>`).join("") || `<div class="muted small">No passkeys yet</div>`}
  <form id="pa" class="row" style="margin-top:8px"><input name="label" placeholder="Name, e.g. My laptop" maxlength="40"><button class="btn p">Add a passkey</button></form>` : notice("warn", "This browser does not support passkeys.")}`;
  if (!supported) return;
  $("#pa", el).onsubmit = e => { e.preventDefault(); run(async () => { try { await passkeyRegister(e.target.label.value || "Passkey"); } catch (x) { throw x.name === "NotAllowedError" ? new Error("Passkey creation was cancelled") : x; } toast("Passkey added"); passkeyPanel(el); }); };
  el.querySelectorAll("[data-pk]").forEach(b => b.onclick = () => run(async () => { await api("/auth/webauthn/credentials/" + b.dataset.pk, { method: "DELETE" }); passkeyPanel(el); }));
}

/* ---- offline-capable shell (the service worker never caches /api) */
if ("serviceWorker" in navigator && location.protocol !== "file:") navigator.serviceWorker.register("/sw.js").catch(() => { });

/* ---- document chat: every answer is either the document's own lines (with line numbers) or an honest "not found" */
const MODE_LABEL = {
  "extractive": ["ok", "Copied from the document - nothing written by AI"],
  "llm-verified": ["ok", "AI-worded answer · every quote checked word-for-word against the document"],
  "llm-rejected-extractive-fallback": ["warn", "AI answer failed verification and was discarded - showing the document's own lines"]
};
function chatPanel(d, root, opt = {}) {
  const hist = [], getLang = opt.lang || (() => $("#lg").value);
  root.innerHTML = `${opt.bare ? "" : `<h3 style="margin:0 0 6px">Ask about this document</h3>
  <div class="muted small" style="margin-bottom:8px">Answers come only from this document and cite its line numbers. If the document does not say, the assistant says so instead of guessing. Not legal advice.</div>`}
  <div class="chat chatlog" role="log" aria-live="polite"></div>
  <form class="chatf row" style="margin-top:8px"><input class="qq" placeholder="e.g. How much must the purchaser pay?" maxlength="500" style="flex:1" aria-label="Your question" autocomplete="off" required><button class="btn s p">Ask</button></form>`;
  const log = $(".chatlog", root);
  const add = (cls, html) => { const el = document.createElement("div"); el.className = "msg " + cls; el.innerHTML = html; log.appendChild(el); log.scrollTop = log.scrollHeight; return el; };
  const lines = c => c.lines[0] === c.lines[1] ? `line ${c.lines[0]}` : `lines ${c.lines[0]}–${c.lines[1]}`;
  $(".chatf", root).onsubmit = async e => {
    e.preventDefault();
    const q = $(".qq", root).value.trim(); if (!q) return;
    $(".qq", root).value = ""; add("u", esc(q));
    const wait = add("a", `<span class="muted">Searching the document…</span>`);
    try {
      const r = d.help ? await api("/ai/help", { json: { question: q, lang: getLang(), history: hist } }) : await api("/ai/assistant", { json: { doc_id: d.id, action: "ask", question: q, lang: getLang(), history: hist } });
      const [tone, label] = MODE_LABEL[r.mode] || ["ok", r.mode];
      let body;
      if (!r.answerable) {
        body = `<div class="nf"><b>Not found in this document.</b></div>` + (r.glossary && r.glossary.length ? `<div class="small" style="margin-top:6px"><i>General definition from the built-in glossary (not from the document):</i><br>${r.glossary.map(t => esc((t.native ? t.native + " (" + t.term + ")" : t.term) + ": " + t.meaning)).join("<br>")}</div>` : "");
        hist.push({ q, a: "not found in the document" });
      } else {
        const lead = r.mode === "llm-verified" ? `<div style="white-space:pre-wrap;margin-bottom:6px">${esc(r.result.split("\n\nSupporting lines")[0])}</div>` : "";
        const glos = r.mode !== "llm-verified" && r.glossary && r.glossary.length && getLang() !== "en" ? `<div class="small" style="margin-bottom:6px">${r.glossary.map(t => esc((t.native ? t.native + " (" + t.term + ")" : t.term) + ": " + t.meaning)).join("<br>")}</div>` : "";
        const cites = r.citations.map(c => `<blockquote class="cite"><span class="chip">${esc(lines(c))}</span> ${esc(c.quote || c.text)}</blockquote>`).join("");
        const figs = r.figures && r.figures.length ? `<div class="small" style="margin-top:4px"><b>Figures in these lines:</b> ${r.figures.map(f => esc(f.text)).join(" · ")}</div>` : "";
        body = lead + glos + cites + figs;
        hist.push({ q, a: (r.mode === "llm-verified" ? r.result.split("\n\nSupporting lines")[0] : r.citations.map(c => c.text).join(" ")).slice(0, 300) });
      }
      wait.innerHTML = body + (r.answerable ? `<div class="small meta ${tone}">${esc(label)}</div>` : "") + (r.notes || []).filter(n => !/written by an AI model/.test(n)).map(n => `<div class="small meta warn">${esc(n)}</div>`).join("") +
        `<div class="small muted">${esc(r.engine)} · ${esc(r.disclaimer)}</div>`;
    } catch (x) { wait.innerHTML = `<span class="muted">${esc(x.message || "Could not get an answer")}</span>`; }
    log.scrollTop = log.scrollHeight;
  };
}


/* ---- floating assistant: available on every screen once signed in */
(() => {
  const fab = document.createElement("button");
  fab.id = "fab"; fab.type = "button"; fab.hidden = true; fab.setAttribute("aria-label", "Open AI assistant"); fab.setAttribute("aria-expanded", "false"); fab.textContent = "✦ Ask AI";
  const panel = document.createElement("div");
  panel.id = "fabp"; panel.hidden = true; panel.setAttribute("role", "dialog"); panel.setAttribute("aria-label", "AI assistant");
  document.body.append(fab, panel);
  let scope = "help", docs = null, built = false;
  const close = () => { panel.hidden = true; fab.setAttribute("aria-expanded", "false"); fab.focus(); };
  async function mountChat() {
    const box = $("#fabc", panel); box.innerHTML = "";
    const d = scope === "help" ? { help: true } : { id: +scope };
    chatPanel(d, box, { bare: true, lang: () => $("#fabl", panel).value });
    const hint = scope === "help" ? "Ask how to use Justice Ledger." : "Answers come only from the selected document, with line numbers.";
    $("#fabh", panel).textContent = hint + " Not legal advice.";
    $(".qq", box).focus();
  }
  async function build() {
    built = true;
    docs = await api("/documents").catch(() => []);
    panel.innerHTML = `<div class="fabhead"><b>AI assistant</b><button type="button" class="btn s" id="fabx" aria-label="Close assistant">✕</button></div>
      <div class="row" style="margin:8px 0"><select id="fabs" aria-label="What to ask about" style="flex:1"><option value="help">How to use Justice Ledger</option>${docs.filter(x => x.current_version).map(x => `<option value="${x.id}">${esc(x.doc_no)} - ${esc(x.title)}</option>`).join("")}</select>
      <select id="fabl" aria-label="Language" style="width:auto"><option value="en">EN</option><option value="ta">தமிழ்</option><option value="hi">हिन्दी</option></select></div>
      <div class="muted small" id="fabh"></div><div id="fabc"></div>`;
    $("#fabx", panel).onclick = close;
    $("#fabs", panel).onchange = e => { scope = e.target.value; mountChat(); };
    mountChat();
  }
  fab.onclick = async () => {
    const open = panel.hidden; panel.hidden = !open; fab.setAttribute("aria-expanded", String(open));
    if (open) { if (!built) await build(); else $(".qq", panel).focus(); }
  };
  document.addEventListener("keydown", e => { if (e.key === "Escape" && !panel.hidden) close(); });
  setInterval(() => {                       // visible only while signed in; reset when the user changes
    const on = !!S.user; fab.hidden = !on;
    if (!on && (built || !panel.hidden)) { panel.hidden = true; panel.innerHTML = ""; built = false; scope = "help"; }
  }, 600);
})();


/* ---- separate Administrator portal sign-in (#/admin): password, then a mandatory authenticator code */
function adminLoginView(step = "creds", ctx = {}) {
  const steps = {
    creds: `<label for="au">Administrator username</label><input id="au" autocomplete="username" required><label for="ap">Password</label><input id="ap" type="password" autocomplete="current-password" required><p><button class="btn p" style="width:100%">Continue</button></p>`,
    otp: `<p class="muted small">Enter the 6-digit code from your authenticator app.</p><label for="ac">Authenticator code</label><input id="ac" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required><p><button class="btn p" style="width:100%">Sign in</button></p>`,
    enroll: `<div class="notice warn">Administrators must use an authenticator app (Google Authenticator, Microsoft Authenticator, Authy…). Scan this code, then enter the 6-digit code to finish.</div>
      <div style="text-align:center;margin:10px 0"><img alt="Authenticator QR code" width="170" height="170" src="data:image/png;base64,${ctx.qr || ""}"></div><div class="small muted" style="text-align:center">Can't scan? Enter this key: <span class="mono">${esc(ctx.secret || "")}</span></div>
      <label for="ac">Authenticator code</label><input id="ac" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required><p><button class="btn p" style="width:100%">Enable and sign in</button></p>`
  };
  $("#app").innerHTML = `<div class="login admin"><div class="panel box" style="border-top:4px solid var(--bad)">
    <div class="brand"><div class="logo">${scale()}</div><div>Administrator Console<div class="muted small">Restricted access · sessions last ${15} minutes · all sign-ins are logged</div></div></div>
    <form id="af">${steps[step]}</form><div class="small" style="margin-top:10px"><a href="#/">← Back to user sign-in</a></div></div></div>`;
  $("#af").onsubmit = e => { e.preventDefault(); run(async () => {
    if (step === "creds") {
      const r = await api("/admin/login", { json: { username: $("#au").value.trim(), password: $("#ap").value }, noAuthRedirect: true });
      if (r.step === "otp") return adminLoginView("otp", { challenge: r.challenge });
      const s = await api("/admin/otp/setup", { json: { challenge: r.challenge }, noAuthRedirect: true });
      return adminLoginView("enroll", { challenge: r.challenge, qr: s.qr_png_b64, secret: s.secret });
    }
    const path = step === "otp" ? "/admin/otp/verify" : "/admin/otp/enable";
    startSession(await api(path, { json: { challenge: ctx.challenge, code: $("#ac").value.trim() }, noAuthRedirect: true }));
  }).catch(() => { if (step !== "creds") $("#ac").value = ""; }); };
  (step === "creds" ? $("#au") : $("#ac")).focus();
}


/* ---------------------------------------------------------------- profile editing */
function editProfile() {
  const u = S.user;
  const m = modal("Edit profile", `<form id="pf"><div class="phead" style="margin-bottom:8px"><span class="avatar big">${esc(u.full_name[0].toUpperCase())}</span><div><b>@${esc(u.username)}</b><div class="muted small">${esc(ROLE_LABEL[u.role] || u.role)} · username and role can only be changed by an administrator</div></div></div>
    <label for="pn">Full name</label><input id="pn" name="full_name" value="${esc(u.full_name)}" required minlength="2" maxlength="80">
    <div class="grid2"><div><label for="pe2">Email</label><input id="pe2" name="email" type="email" value="${esc(u.email || "")}" placeholder="name@example.com"></div><div><label for="pp">Phone</label><input id="pp" name="phone" value="${esc(u.phone || "")}" placeholder="+91 98765 43210"></div></div>
    <details style="margin-top:10px"><summary>Change password</summary><label for="cp">Current password</label><input id="cp" name="current_password" type="password" autocomplete="current-password"><label for="np">New password</label><input id="np" name="new_password" type="password" autocomplete="new-password"></details>
    <div id="pr"></div><p><button class="btn p">Save changes</button></p></form>`);
  $("#pf", m.el).onsubmit = async e => { e.preventDefault(); const f = Object.fromEntries(new FormData(e.target)); if (!f.new_password) { delete f.new_password; delete f.current_password; }
    try { const r = await api("/auth/profile", { method: "PUT", json: f }); S.user = r.user; toast("Profile updated"); m.close(); render(); }
    catch (er) { $("#pr", m.el).innerHTML = `<div class="notice bad">${esc(er.message)}</div>`; } };
}

/* ---------------------------------------------------------------- "Successfully Added" blockchain animation */
function chainSuccess(r) {
  const bg = document.createElement("div"); bg.className = "chainfx-bg"; bg.setAttribute("role", "status");
  const blocks = [...new Set([Math.max(r.block_index - 2, 0), Math.max(r.block_index - 1, 0), r.block_index])];
  bg.innerHTML = `<div class="chainfx"><div class="cbrow">${blocks.map((n, i) => { const last = i === blocks.length - 1; return `<div class="cb ${last ? "new" : ""}" style="--i:${i}"><small>Block</small><b>#${n}</b><span class="hh">${last ? esc(r.block_hash.slice(0, 8)) : "••••••••"}</span></div>${last ? "" : `<div class="lk" style="--i:${i}"></div>`}`; }).join("")}</div>
    <div class="tick"><svg viewBox="0 0 52 52" width="64" height="64" aria-hidden="true"><circle cx="26" cy="26" r="24" fill="none" stroke="currentColor" stroke-width="3"/><path d="M14 27l8 8 16-17" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
    <h2>Successfully Added</h2><p><b>${esc(r.doc_no)}</b> is now sealed in block #${r.block_index} of the blockchain${r.ownership_attested ? " with your signed ownership declaration" : ""}.</p><div class="mono small">${esc(r.sha256)}</div><button class="btn p">Done</button></div>`;
  const close = () => bg.remove(); bg.onclick = e => { if (e.target === bg || e.target.closest("button")) close(); };
  document.body.appendChild(bg); bg.querySelector("button").focus(); setTimeout(close, 7000);
}


/* ---------------------------------------------------------------- welcome splash shown right after a sign-in */
function welcomeSplash() {
  if (document.querySelector(".welcome")) return;
  const w = document.createElement("div"); w.className = "welcome"; w.setAttribute("aria-hidden", "true");
  w.innerHTML = `<div class="wbox"><img src="/img/justice-scales.png" alt="" width="220" height="220"><h2>Welcome, ${esc((S.user.full_name || "").split(" ")[0])}</h2><p>JusticeLedger · Legal eVault</p></div>`;
  document.body.appendChild(w);
  const end = () => { w.classList.add("out"); setTimeout(() => w.remove(), 500); document.removeEventListener("click", end); document.removeEventListener("keydown", end); };
  setTimeout(() => { document.addEventListener("click", end); document.addEventListener("keydown", end); }, 150);   // any click or key skips it
  setTimeout(end, 2400);
}
