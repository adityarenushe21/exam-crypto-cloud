// Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
"use strict";
/* ExamVault dashboard (vanilla JS, no build step).
 * Security: every server value is inserted with textContent (never innerHTML), the page's CSP
 * forbids inline scripts and inline style attributes, and the session token lives only in
 * sessionStorage for this tab. The backend re-checks every role; hiding a button is NOT security. */

const API = "/api/v1";
const state = {
  token: sessionStorage.getItem("cc_token") || "", user: null, timer: null, tick: null,
  demo: null, arch: null, released: {}, lastSeal: null, busy: false, seenSeq: 0,
};

// ------------------------------------------------------------------ helpers
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
const ICONS = {
  check: ["M5 12l5 5L20 7"], x: ["M6 6l12 12M18 6L6 18"], clock: ["M12 7v5l3 2", "C12 12 9"],
  lock: ["M7 11V8a5 5 0 0 1 10 0v3", "R5 11 14 10"], unlock: ["M7 11V8a5 5 0 0 1 9.6-2", "R5 11 14 10"],
  shield: ["M12 3 5 6v5c0 4.4 3 8.3 7 10 4-1.7 7-5.6 7-10V6l-7-3Z"], key: ["C8 14 4", "M11 11l9-9M17 5l3 3M15 7l2 2"],
  chain: ["M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7", "M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"],
  db: ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  cpu: ["R6 6 12 12", "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"],
  eye: ["M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z", "C12 12 3"],
  file: ["M14 3H6v18h12V7l-4-4Z", "M14 3v4h4", "M9 13h6M9 17h6"], upload: ["M12 16V4M7 9l5-5 5 5", "M4 16v4h16v-4"],
  users: ["C9 8 3.5", "M2 20c0-3.3 3.1-6 7-6s7 2.7 7 6", "M16 4.5a3.5 3.5 0 0 1 0 7M22 20c0-2.8-2-5-5-5.7"],
  alert: ["M12 3 2 20h20L12 3Z", "M12 10v4M12 17v.5"], list: ["M8 6h13M8 12h13M8 18h13M3 6h.5M3 12h.5M3 18h.5"],
  server: ["R3 4 18 7", "R3 13 18 7", "M7 7.5h.5M7 16.5h.5"], download: ["M12 4v12M7 11l5 5 5-5", "M4 20h16"],
  bolt: ["M13 2 4 14h7l-1 8 9-12h-7l1-8Z"], hash: ["M5 9h14M5 15h14M10 3 8 21M16 3l-2 18"],
  user: ["C12 8 4", "M4 21c0-4 3.6-7 8-7s8 3 8 7"], play: ["M7 4l13 8-13 8V4Z"],
};
function icon(name, cls = "icon") {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", cls); s.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name] || []) {
    let el;
    if (d[0] === "C") { const [cx, cy, r] = d.slice(1).trim().split(/\s+/); el = document.createElementNS(ns, "circle"); el.setAttribute("cx", cx); el.setAttribute("cy", cy); el.setAttribute("r", r); }
    else if (d[0] === "R") { const [x, y, w, hh] = d.slice(1).trim().split(/\s+/); el = document.createElementNS(ns, "rect"); el.setAttribute("x", x); el.setAttribute("y", y); el.setAttribute("width", w); el.setAttribute("height", hh); el.setAttribute("rx", "2"); }
    else { el = document.createElementNS(ns, "path"); el.setAttribute("d", d); }
    s.append(el);
  }
  return s;
}
const $main = () => document.getElementById("main");
let drawToken = 0;
/* A render started for an older navigation must not draw over a newer page. */
function view() { const t = drawToken; return (...nodes) => { if (t === drawToken) show(...nodes); }; }
function show(...nodes) { $main().replaceChildren(...nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false)); }
function banner(msg, kind = "err") {
  const b = document.getElementById("banner");
  if (!msg) { b.hidden = true; return; }
  b.className = "banner " + kind; b.textContent = msg; b.hidden = false;
  if (kind === "ok") setTimeout(() => { if (b.textContent === msg) b.hidden = true; }, 9000);
  window.scrollTo({ top: 0, behavior: "smooth" });
}
const local = (utc) => utc ? new Date(utc).toLocaleString() : "—";
const short = (s, n = 12) => (s && String(s).length > n ? String(s).slice(0, n) + "…" : s || "—");
const bytes = (n) => n >= 1048576 ? (n / 1048576).toFixed(2) + " MB" : n >= 1024 ? (n / 1024).toFixed(1) + " KB" : n + " B";
function ago(utc) {
  const s = Math.round((Date.now() - new Date(utc)) / 1000);
  if (s < 5) return "just now"; if (s < 60) return s + " s ago"; if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago"; return new Date(utc).toLocaleDateString();
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const BADGE = {
  RELEASABLE: "ok", RELEASED: "ok", valid: "ok", SUCCESS: "ok", CLOSED: "plain", ANCHORED: "ok", MOCK_ANCHORED: "ok",
  NOT_YET_RELEASABLE: "plain", AWAITING_CUSTODIANS: "warn", SEALED: "violet", REVIEWING: "warn", ACKNOWLEDGED: "warn",
  MEDIUM: "warn", DENIED: "warn", LOW: "plain", NEW: "bad", BLOCKED: "bad", HIGH: "bad", FAILED: "bad", invalid: "bad",
  mismatch: "bad", FROZEN: "bad", REVOKED: "bad", COMPROMISED: "bad", ERROR: "bad", RESTRICTED: "bad", LOCKED: "bad",
  "AUDIT LOG TAMPERED": "bad", "NOT ON CHAIN": "warn", active: "ok", LIFTED: "ok", running: "ok", OK: "ok", off: "plain",
};
const badge = (v, kind) => h("span", { class: "badge " + (kind || BADGE[v] || "") }, v ?? "—");
const ROLE_NAME = { admin: "Administrator", auditor: "Auditor", exam_authority: "Exam authority", release_officer: "Release officer" };
const STATUS_TEXT = { RELEASABLE: "Ready to release", AWAITING_CUSTODIANS: "Waiting for custodians", NOT_YET_RELEASABLE: "Locked until exam time", BLOCKED: "BLOCKED", ERROR: "Error" };

const PUBLIC_PATHS = ["/auth/login", "/_demo/accounts", "/_demo/quick-login"];
async function api(path, opts = {}) {
  // Signed out (or a refresh still running from before sign-out): never send a request that
  // can only be refused - it would show up in the audit log as an unauthenticated request.
  const token = opts.token || state.token;
  if (!token && !PUBLIC_PATHS.some((p) => path.startsWith(p))) throw new Error("signed out");
  const headers = Object.assign({}, opts.headers || {});
  if (token) headers.Authorization = "Bearer " + token;
  if (opts.auto) headers["X-Auto-Refresh"] = "1";      // timed refresh: audited, not scored by the AI
  let body = opts.body;
  if (body && !(body instanceof FormData)) { headers["Content-Type"] = "application/json"; body = JSON.stringify(body); }
  const res = await fetch(API + path, { method: opts.method || "GET", headers, body });
  if (opts.raw && res.ok) return res;
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.startsWith("/auth/login") && !path.startsWith("/_demo/quick-login")) { logout(true); throw new Error(data.message || "session expired"); }
  if (!res.ok) { const e = new Error(data.message || data.reason_code || res.statusText); e.code = data.reason_code; e.status = res.status; e.data = data; throw e; }
  return data;
}

async function busyBtn(btn, label, fn) {
  const old = btn ? [...btn.childNodes] : null;
  if (btn) { btn.disabled = true; btn.classList.add("working"); btn.replaceChildren(label); }
  try { return await fn(); }
  finally { if (btn && btn.isConnected) { btn.disabled = false; btn.classList.remove("working"); btn.replaceChildren(...old); } }
}

// --------------------------------------------------------------- navigation
const PAGES = {
  live:   { title: "How it works", roles: ["admin", "auditor", "exam_authority", "release_officer"], render: renderLive, refresh: 5000 },
  papers: { title: "Papers", roles: ["admin", "auditor", "exam_authority", "release_officer"], render: renderPapers, refresh: 10000 },
  alerts: { title: "AI alerts", roles: ["admin", "auditor"], render: renderAlerts, refresh: 10000 },
  audit:  { title: "Audit log", roles: ["admin", "auditor"], render: renderAudit },
  access: { title: "Access", roles: ["admin", "auditor"], render: renderAccess },
  system: { title: "System", roles: ["admin", "auditor"], render: renderSystem, refresh: 10000 },
  paper:  { title: "Paper", roles: ["admin", "auditor", "exam_authority", "release_officer"], render: renderPaper, refresh: 10000, hidden: true },
};
const HOME = { admin: "live", auditor: "live", exam_authority: "papers", release_officer: "papers" };
const allowed = () => Object.entries(PAGES).filter(([, p]) => state.user && p.roles.includes(state.user.role));
const hashParts = () => location.hash.replace(/^#\/?/, "").split("?")[0].split("/");
const current = () => hashParts()[0] || "";
const isAdmin = () => state.user && state.user.role === "admin";
const canReadEvents = () => state.user && ["admin", "auditor"].includes(state.user.role);

function renderNav() {
  const nav = document.getElementById("nav"), who = document.getElementById("who");
  if (!state.user) { nav.replaceChildren(); who.replaceChildren(); document.getElementById("envbar").hidden = true; return; }
  const cur = current() === "paper" ? "papers" : current();
  nav.replaceChildren(...allowed().filter(([, p]) => !p.hidden).map(([k, p]) => h("a", { href: "#/" + k, class: cur === k ? "active" : null }, p.title)));
  who.replaceChildren(h("div", {}, h("div", { class: "name" }, state.user.username), h("div", { class: "role" }, ROLE_NAME[state.user.role] || state.user.role)),
    h("button", { onclick: () => logout(false) }, "Log out"));
}

function renderEnv() {
  const bar = document.getElementById("envbar"), a = state.arch;
  if (!state.user || !a) { bar.hidden = true; return; }
  const host = a.host || {}, st = a.storage || {}, ch = a.chain || {}, ai = a.ai || {};
  const realChain = ch.mode === "gateway";
  bar.replaceChildren(
    h("span", { class: "lbl" }, "Running on"),
    h("span", { class: "chip aws" + (host.cloud === "AWS EC2" ? "" : " demo") }, h("span", { class: "dot" }), host.cloud === "AWS EC2" ? `AWS EC2 · ${host.instance_type || ""} · ${host.region || ""}` : "Local machine"),
    h("span", { class: "chip store" }, h("span", { class: "dot" }), st.kind === "s3" ? `Amazon S3 · ${st.bucket}` : "Storage: local disk"),
    h("span", { class: "chip chain " + (ch.reachable === false ? "bad" : "ok") }, h("span", { class: "dot" }),
      realChain ? `Ethereum (Hardhat) · block ${ch.block_number ?? "?"}` : "Blockchain: simulated"),
    h("span", { class: "chip ai " + (ai.running ? "ok" : "warn") }, h("span", { class: "dot" }), ai.running ? "AI watcher on" : "AI watcher off"),
    a.demo_mode ? h("span", { class: "chip demo" }, "Demo mode") : null);
  bar.hidden = false;
}

async function loadArch() {
  try { state.arch = await api("/system/architecture", { auto: true }); } catch (_) { /* optional */ }
  renderEnv();
}

async function route() {
  banner(""); state.formDirty = false;
  clearInterval(state.timer); clearInterval(state.tick);
  if (!state.user) { ++drawToken; return renderLogin(); }
  let key = current();
  if (!PAGES[key] || !PAGES[key].roles.includes(state.user.role)) { location.hash = "#/" + (HOME[state.user.role] || allowed()[0][0]); return; }
  renderNav();
  if (state.demo === null) { try { state.demo = await api("/_demo/status"); } catch (_) { state.demo = {}; } }
  if (!state.arch) loadArch();
  const page = PAGES[key], hash = location.hash;
  const my = ++drawToken;
  try { await page.render(false); } catch (e) { if (my === drawToken) banner(e.message); }
  state.tick = setInterval(tickCountdowns, 1000);
  if (page.refresh) state.timer = setInterval(() => {
    const typing = document.activeElement && ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName);
    if (!typing && !state.busy && !state.formDirty && location.hash === hash) page.render(true).catch(() => {});
  }, page.refresh);
}

// --------------------------------------------------------------- countdowns
function countdown(releaseUtc) {
  const passed = new Date(releaseUtc) - Date.now() <= 0;
  return h("div", { class: "countdown" + (passed ? " open" : ""), "data-at": releaseUtc }, fmtLeft(releaseUtc));
}
function fmtLeft(utc) {
  const s = Math.floor((new Date(utc) - Date.now()) / 1000);
  if (s <= 0) return "exam time reached";
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
  const p = (n) => String(n).padStart(2, "0");
  return (d ? d + "d " : "") + `${p(hh)}:${p(mm)}:${p(ss)}`;
}
function tickCountdowns() {
  let crossed = false;
  document.querySelectorAll(".countdown[data-at]").forEach((el) => {
    const before = el.classList.contains("open");
    const t = fmtLeft(el.dataset.at);
    el.replaceChildren(t, h("small", {}, t === "exam time reached" ? "release time has passed" : "until release"));
    el.classList.toggle("open", t === "exam time reached");
    if (!before && t === "exam time reached") crossed = true;
  });
  if (crossed && !state.busy && !state.formDirty) { const p = PAGES[current()]; if (p) setTimeout(() => p.render(true).catch(() => {}), 1200); }
}

// -------------------------------------------------------------------- login
const LOGIN_STEPS = [
  ["lock", "Encrypted at upload", "Each paper is locked with AES-256-GCM; the key is wrapped with quantum-safe ML-KEM-768."],
  ["shield", "Signed and fingerprinted", "An ML-DSA-65 signature and a SHA3-256 fingerprint make any change detectable."],
  ["chain", "Registered on a blockchain", "A smart contract holds the fingerprint and refuses release before exam time."],
  ["users", "Released only by 3 of 5 custodians", "No single person - not even an administrator - can open a paper early."],
  ["eye", "Watched by AI", "Every action is logged, signed and scored; suspicious behaviour raises an explained alert."],
];
async function renderLogin(needMfa = false, keep = {}) {
  renderNav();
  const err = h("p", { class: "badge bad login-msg" });
  const user = h("input", { name: "username", autocomplete: "username", required: true, value: keep.u || "" });
  const pass = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true });
  const code = needMfa ? h("input", { name: "totp", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6", required: true }) : null;
  if (keep.p) pass.value = keep.p;
  const done = (r) => {
    state.token = r.token; sessionStorage.setItem("cc_token", r.token); state.user = { username: r.username, role: r.role };
    const home = "#/" + (HOME[r.role] || "live");
    if (location.hash === home) route(); else location.hash = home;     // hashchange runs route() once
  };
  const form = h("form", { class: "stack", onsubmit: async (ev) => {
      ev.preventDefault();
      try { done(await api("/auth/login", { method: "POST", body: { username: user.value, password: pass.value, totp: code ? code.value : null } })); }
      catch (e) {
        if (e.code === "MFA_REQUIRED") return renderLogin(true, { u: user.value, p: pass.value });
        err.textContent = e.message;
      }
    } },
    h("label", {}, "Username", user), h("label", {}, "Password", pass),
    code && h("label", {}, "Authenticator code", code),
    h("button", { class: "primary big", type: "submit" }, needMfa ? "Verify code" : "Sign in"), err);
  const quick = h("div", { class: "quicklogin", hidden: true });
  show(h("div", { class: "login-wrap" },
    h("div", { class: "login-side" },
      h("h1", {}, "Exam papers that cannot leak early"),
      h("p", {}, "ExamVault keeps question papers encrypted until the exam starts, and records every attempt to open them."),
      h("ul", { class: "login-steps" }, LOGIN_STEPS.map(([ic, t, d]) => h("li", {}, h("div", { class: "n" }, icon(ic)), h("div", {}, h("b", {}, t), h("span", {}, d)))))),
    h("div", { class: "login-form" },
      h("h2", {}, "Sign in"),
      h("p", { class: "muted small" }, "Accounts are created by an administrator. Five wrong attempts lock an account for 15 minutes."),
      form, quick)));
  (code || user).focus();
  try {
    const { accounts } = await api("/_demo/accounts");
    if (accounts && accounts.length) {
      quick.replaceChildren(h("h3", {}, "Demo: sign in with one click"),
        h("p", { class: "muted small" }, "Demo mode only - switch roles quickly while presenting. Disabled in production."),
        h("div", { class: "grid" }, accounts.map((a) => h("button", { type: "button", onclick: async () => {
          try { done(await api("/_demo/quick-login", { method: "POST", body: { username: a.username } })); } catch (e) { err.textContent = e.message; }
        } }, h("span", {}, a.username), h("small", {}, ROLE_NAME[a.role] || a.role)))));
      quick.hidden = false;
    }
  } catch (_) { /* not in demo mode */ }
}

async function logout(expired) {
  clearInterval(state.timer); clearInterval(state.tick); ++drawToken;
  const token = state.token; state.token = "";        // from now on no request leaves this tab
  if (!expired && token) { try { await api("/auth/logout", { method: "POST", token }); } catch (_) {} }
  Object.values(state.released).forEach((r) => URL.revokeObjectURL(r.url));
  Object.assign(state, { token: "", user: null, demo: null, arch: null, released: {}, lastSeal: null, seenSeq: 0 });
  sessionStorage.removeItem("cc_token");
  clearInterval(state.timer); clearInterval(state.tick); location.hash = ""; route();
  if (expired) banner("Your session expired - please sign in again.");
}

// ---------------------------------------------------------- how it works
function facts(rows) {
  return h("dl", { class: "facts" }, rows.filter(Boolean).map(([k, v, mono]) => h("div", {}, h("dt", {}, k), h("dd", { class: mono ? "mono" : null }, v ?? "—"))));
}
function node(cls, ic, title, text, rows) {
  return h("div", { class: "node " + cls }, h("div", { class: "head" }, h("span", { class: "num" }), icon(ic), h("b", {}, title)), h("p", {}, text), facts(rows));
}

async function renderLive(auto = false) {
  const draw = view();
  const [a] = await Promise.all([api("/system/architecture", { auto: true })]);
  state.arch = a; renderEnv();
  const host = a.host || {}, st = a.storage || {}, ch = a.chain || {}, ai = a.ai || {}, k = a.keys || {}, au = a.audit || {};
  const real = ch.mode === "gateway";
  const pipeline = h("div", { class: "pipeline" },
    node("host", "server", "Server", host.cloud === "AWS EC2" ? "Runs on an AWS EC2 virtual machine." : "Runs on this computer.", [
      ["where", host.cloud === "AWS EC2" ? `${host.instance_id} (${host.instance_type})` : "local machine"],
      host.region ? ["region", `${host.region} / ${host.availability_zone}`] : null,
      host.cloud === "AWS EC2" ? ["IAM role", host.iam_role || "none attached"] : null,
      ["OS / Python", `${host.platform} · ${host.python}`]]),
    node("", "lock", "Encrypt", "The PDF is encrypted the moment it is uploaded. The plain PDF is never stored.", [
      ["key wrap", "ML-KEM-768 (quantum-safe)"], ["cipher", "AES-256-GCM"], ["key derivation", "HKDF-SHA-256"],
      ["release key id", short(k.recipient_key_id, 16), true]]),
    node("", "shield", "Sign", "A fingerprint of the encrypted file and the release time are signed.", [
      ["signature", "ML-DSA-65 (quantum-safe)"], ["fingerprint", "SHA3-256"], ["signer key id", short(k.signer_key_id, 16), true],
      ["key files", k.protection]]),
    node("store", "db", "Store", st.kind === "s3" ? "Only ciphertext goes to a private Amazon S3 bucket, encrypted again by AWS." : "Only ciphertext is written to disk, write-once.", [
      ["backend", st.backend], st.kind === "s3" ? ["bucket", st.bucket] : ["folder", short(st.root, 34)],
      st.kind === "s3" ? ["region", st.region] : null, ["AWS encryption", st.server_side_encryption || "n/a (local disk)"],
      ["overwrite", "refused (write-once)"]]),
    node("chain", "chain", "Blockchain", real ? "A real Ethereum node runs the ExamVault smart contract." : "A simulated chain that enforces the same contract rules.", [
      ["network", real ? `${ch.network} (chain id ${ch.chain_id})` : "simulated"], real ? ["latest block", ch.block_number] : ["papers registered", ch.papers_registered],
      real && ch.contracts ? ["ExamVault contract", short(ch.contracts.ExamVault, 18), true] : null,
      ["custodians", `${ch.threshold ?? 3} of ${ch.custodians ?? 5} must approve`], ["reachable", ch.reachable === false ? "NO - release fails closed" : "yes"]]),
    node("people", "users", "Custodians", "After exam time, 3 of 5 independent custodians approve on-chain.", [
      ["before exam time", "contract refuses (TooEarly)"], ["fewer than 3", "paper stays locked"], ["admin alone", "cannot release"],
      ["demo", a.demo_mode && state.demo && state.demo.custodian_approve ? "button plays the custodians" : "custodians use their own keys"]]),
    node("release", "unlock", "Release", "Six checks must pass before the private key is even unlocked.", [
      ["1-2", "signature + trusted signer"], ["3", "fingerprint of stored file"], ["4", "signed release time"],
      ["5-6", "on-chain record + 3/5 approvals"], ["then", "ML-KEM decrypt + GCM check"]]),
    node("ai", "eye", "Audit + AI", "Every action is a signed, hash-chained log entry; an AI scores each one.", [
      ["log entries", au.events], ["last hash", short(au.last_hash, 16), true], ["anchored on-chain up to", "#" + (ch.anchored_events_up_to_seq ?? "?")],
      ["AI model", ai.running ? "rules + Isolation Forest + Random Forest" : "off"], ["open alerts", (a.alerts || {}).open]]));

  const parts = [
    h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "How ExamVault protects a paper"),
      h("p", { class: "sub" }, "Live view of the running system: every value on this page is read from the server right now."))),
    pipeline];
  if (canReadEvents()) {
    const [{ events }, { alerts }] = await Promise.all([api("/events?limit=200", { auto: true }), api("/alerts")]);
    // Live view: only what matters for the story (page views stay in the full Audit log).
    const quiet = (e) => e.action === "AUTO_REFRESH" || (e.event_type === "STATUS_CHECK" && e.result === "SUCCESS" && e.action !== "CIPHERTEXT_DOWNLOAD")
      || e.event_type === "MANIFEST_READ" && e.result === "SUCCESS" || (e.event_type === "AUTH" && e.action === "REQUEST" && e.result === "SUCCESS");
    const shown = events.filter((e) => !quiet(e)).slice(-14).reverse();
    const prev = state.seenSeq; state.seenSeq = Math.max(prev, ...events.map((e) => e.seq), 0);
    parts.push(h("div", { class: "grid two" },
      h("div", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "Live activity"), h("span", { class: "spacer" }), h("span", { class: "muted small" }, "signed audit log · updates every 5 s · ", h("a", { href: "#/audit" }, "full log →"))),
        shown.length ? h("ul", { class: "feed" }, shown.map((e) => feedItem(e, prev && e.seq > prev))) : h("div", { class: "empty" }, "Nothing yet - seal a paper to start.")),
      h("div", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "AI alerts"), h("span", { class: "spacer" }), h("a", { href: "#/alerts", class: "small" }, "all alerts →")),
        alerts.length ? h("ul", { class: "feed" }, alerts.slice(0, 6).map(alertItem)) : h("div", { class: "empty" }, "No alerts. Try releasing a paper too early a few times."))));
  } else {
    parts.push(h("div", { class: "card demo-note" }, h("b", {}, "Your role: "), ROLE_NAME[state.user.role], ". ",
      state.user.role === "exam_authority" ? "Go to Papers to seal a new paper." : "Go to Papers to release a paper when its exam starts.",
      " The activity log and AI alerts are visible to administrators and auditors."));
  }
  draw(parts);
}

/* Plain-English text for every refusal, so a demo audience understands it. */
const WHY = {
  RELEASE_TIME_NOT_REACHED: "Too early - the exam has not started yet. The paper stays encrypted until its release time.",
  CHAIN_NOT_RELEASED: "Waiting for custodians - the release time has passed, but 3 of 5 custodians have not approved on the blockchain yet.",
  CHAIN_PAPER_BLOCKED: "Blocked - this paper was frozen or revoked on the blockchain.",
  CHAIN_UNKNOWN_PAPER: "This paper is not registered on the blockchain, so it cannot be released.",
  CHAIN_UNAVAILABLE: "The blockchain cannot be reached, so release is refused (fail closed).",
  CIPHERTEXT_DIGEST_MISMATCH: "TAMPERING DETECTED - the stored encrypted file no longer matches its signed fingerprint (SHA3-256). Release blocked and the AI has been alerted.",
  SIGNATURE_INVALID: "TAMPERING DETECTED - the paper's signed manifest is not valid. Release blocked.",
  UNTRUSTED_SIGNER: "TAMPERING DETECTED - the manifest was signed by an unknown key. Release blocked.",
  DECRYPTION_AUTHENTICATION_FAILED: "TAMPERING DETECTED - decryption failed its integrity check. Release blocked.",
  CHAIN_RECORD_MISMATCH: "TAMPERING DETECTED - the blockchain record does not match this paper. Release blocked.",
  ROLE_NOT_ALLOWED: "Not allowed for your role.",
  ACCOUNT_RESTRICTED: "Your account is restricted by an administrator.",
};

function eventStory(e) {
  const who = h("b", {}, e.actor_id || "unknown");
  const paper = e.paper_id ? h("span", { class: "mono" }, " " + e.paper_id) : "";
  const ok = e.result === "SUCCESS";
  const why = e.reason_code ? (WHY[e.reason_code] || e.reason_code) : "";
  switch (e.event_type) {
    case "AUTH":
      if (e.action === "LOGIN" || e.action === "DEMO_QUICK_LOGIN") return ok ? ["user", "info", [who, " signed in", e.action === "DEMO_QUICK_LOGIN" ? " (demo shortcut)" : ""]] : ["x", "bad", ["Failed sign-in for ", who, ` - ${e.reason_code}`]];
      if (e.action === "LOGOUT") return ["user", "", [who, " signed out"]];
      return ["alert", "warn", ["Request refused for ", who, ` - ${e.reason_code || "no valid session"}`]];
    case "UPLOAD": return ok ? ["lock", "ok", [who, " sealed", paper, " - encrypted, signed and registered on-chain"]] : ["x", "bad", [who, " tried to upload a paper - ", why]];
    case "RELEASE_REQUEST":
      if (ok) return ["unlock", "ok", [who, " released", paper, " - all checks passed, decrypted"]];
      return [e.result === "FAILED" ? "alert" : "clock", e.result === "FAILED" ? "bad" : "warn", [who, " tried to release", paper, " - refused: ", why]];
    case "STATUS_CHECK":
      if (e.action === "INSPECT") return ["eye", "", [who, " opened the security view of", paper]];
      if (e.action === "CIPHERTEXT_DOWNLOAD") return ["download", "warn", [who, " downloaded the raw encrypted file of", paper, " (attacker view)"]];
      if (e.paper_id && !ok) return ["alert", "bad", [who, " checked", paper, " - ", why]];
      return ["list", "", [who, " viewed ", e.paper_id ? ["paper", paper] : "the papers list"]];
    case "MANIFEST_READ": return ["file", "", [who, " read the signed manifest of", paper]];
    case "ANCHOR": return ["chain", "violet", [who, ok ? " anchored audit log entries on the blockchain" : " - anchoring failed: " + e.reason_code]];
    case "ADMIN_ACTION": {
      const t = e.target_actor_id ? h("b", {}, " " + e.target_actor_id) : "";
      const A = {
        DEMO_CUSTODIAN_APPROVE: ["users", "violet", ["Custodians approved", paper, " on the blockchain (demo button, by ", who, ")"]],
        DEMO_TAMPER_CIPHERTEXT: ["bolt", "bad", [who, " SIMULATED TAMPERING: changed one byte of", paper, "'s encrypted file"]],
        RESTRICT_ACCOUNT: ["shield", "bad", [who, " restricted", t]], LIFT_RESTRICTION: ["shield", "ok", [who, " lifted the restriction on", t]],
        CREATE_USER: ["user", "info", [who, " created account", t]],
      };
      if (A[e.action]) return A[e.action];
      if (e.reason_code === "ROLE_NOT_ALLOWED") return ["x", "warn", [who, " tried an admin action - not allowed"]];
      return ["shield", "", [who, " ", String(e.action || "admin action").toLowerCase().replaceAll("_", " ")]];
    }
    default: return ["list", "", [who, " ", e.event_type]];
  }
}
function feedItem(e, fresh) {
  const [ic, kind, what] = eventStory(e);
  return h("li", { class: fresh ? "fresh" : null }, h("div", { class: "ic " + kind }, icon(ic)),
    h("div", {}, h("div", { class: "what" }, what), h("div", { class: "meta" }, `#${e.seq} · hash ${short(e.event_hash, 14)} · signed ML-DSA-65`)),
    h("div", { class: "when" }, ago(e.timestamp_utc)));
}
function alertItem(a) {
  return h("li", {}, h("div", { class: "ic " + (a.severity === "HIGH" ? "bad" : "warn") }, icon("alert")),
    h("div", {}, h("div", { class: "what" }, badge(a.severity), " ", h("b", {}, a.actor_id), " · ", (a.reason_codes || []).map((r) => REASON[r] || r).join("; ")),
      h("div", { class: "meta" }, `score ${a.risk_score}/100 · ${a.status}${a.suppressed_count ? ` · ${a.suppressed_count + 1} events` : ""}`)),
    h("div", { class: "when" }, ago(a.event_time_utc || a.created_at_utc)));
}

// ------------------------------------------------------------------- papers
function stagesFor(p) {
  const tampered = p.integrity_status === "mismatch" || p.signature_status === "invalid";
  const bc = p.blockchain || {};
  const timeOk = p.release_at_utc && new Date(p.release_at_utc) <= Date.now();
  const custOk = bc.status === "RELEASED";
  const st = (cls, ic, title, sub) => h("div", { class: "stage " + cls }, h("b", {}, icon(ic), title), h("span", {}, sub));
  const bar = h("div", { class: "bar" + (custOk ? " ok" : "") }, h("i"));
  bar.firstChild.style.width = Math.min(100, ((bc.approvals || 0) / (bc.threshold || 3)) * 100) + "%";
  return h("div", { class: "stages" },
    tampered ? st("fail", "alert", "Tampered", "stored file was changed") : st("done", "lock", "Sealed", "encrypted + signed"),
    bc.found ? st("done", "chain", "On blockchain", short(bc.tx_id || bc.chain_paper_id, 14)) : st("fail", "chain", "Not on chain", bc.reason_code || "not registered"),
    h("div", { class: "stage " + (custOk ? "done" : timeOk ? "now" : "") }, h("b", {}, icon("users"), `Custodians ${bc.approvals || 0}/${bc.threshold || 3}`),
      h("span", {}, custOk ? "approved on-chain" : timeOk ? "waiting for approval" : "allowed after exam time"), bar),
    state.released[p.paper_id] ? st("done", "unlock", "Released", "decrypted for you") :
      p.release_status === "RELEASABLE" ? st("now", "unlock", "Ready", "release officer can open") : st("", "clock", "Locked", timeOk ? "needs custodians" : "until exam time"));
}

async function renderPapers(auto = false) {
  const draw = view();
  const { papers } = await api("/dashboard/papers", { auto });
  const role = state.user.role;
  const list = papers.slice().sort((x, y) => String(y.created_at_utc || "").localeCompare(String(x.created_at_utc || "")));
  const cards = list.map((p) => {
    const tampered = p.integrity_status === "mismatch" || p.signature_status === "invalid";
    return h("div", { class: "card paper" + (tampered ? " tampered" : "") },
      h("div", {},
        h("div", { class: "title" }, h("b", {}, p.exam_id || p.paper_id), badge(STATUS_TEXT[p.release_status] || p.release_status, BADGE[p.release_status])),
        h("div", { class: "ids" }, h("span", { class: "mono" }, p.paper_id), ` · v${p.paper_version || "?"} · opens ${local(p.release_at_utc)}`)),
      h("div", { class: "side" }, p.release_at_utc ? countdown(p.release_at_utc) : null,
        h("div", { class: "actions" }, paperActions(p, role, false))),
      stagesFor(p));
  });
  const demo = state.demo || {};
  draw(
    h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "Papers"),
      h("p", { class: "sub" }, "A paper opens only after its exam time AND after 3 of 5 custodians approve on the blockchain. Click a paper's Security view to see exactly what protects it."))),
    state.lastSeal ? sealReceipt(state.lastSeal) : null,
    role === "exam_authority" ? uploadForm() : null,
    demo.demo_mode ? h("div", { class: "card demo-note" }, h("b", {}, "Demo tips: "),
      role === "release_officer" ? "click Release before exam time (refused), after it (waiting for custodians), then Approve as custodians and Release again." :
      role === "admin" ? "Simulate tampering on a paper, then sign in as the release officer and try to release it - watch the checks fail and the AI raise an alert." :
      role === "exam_authority" ? "use Generate sample paper and a release time 2 minutes ahead." : "open a paper's Security view.") : null,
    h("h2", {}, `${papers.length} paper${papers.length === 1 ? "" : "s"}`),
    cards.length ? h("div", { class: "papers" }, cards) : h("div", { class: "card empty" }, "No papers yet."));
  tickCountdowns();
}

function paperActions(p, role, detail) {
  const demo = state.demo || {}, out = [];
  if (!detail) out.push(h("a", { class: "button", href: `#/paper/${encodeURIComponent(p.paper_id)}` }, icon("eye"), "Security view"));
  if (role === "release_officer")
    out.push(h("button", { class: p.release_status === "RELEASABLE" ? "primary" : "", onclick: (ev) => releaseFlow(p.paper_id, ev.currentTarget) }, icon("unlock"), "Release"));
  const chainDone = p.blockchain && p.blockchain.status === "RELEASED";
  if (demo.custodian_approve && !chainDone && role !== "auditor")
    out.push(h("button", { onclick: (ev) => demoApprove(p.paper_id, ev.currentTarget), title: "Demo only: the 3 custodians approve on the blockchain" }, icon("users"), "Approve as custodians (demo)"));
  if (demo.simulate_tampering && role === "admin")
    out.push(h("button", { class: "danger", onclick: (ev) => demoTamper(p.paper_id, ev.currentTarget), title: "Demo only: corrupts one byte of the stored encrypted file" }, icon("bolt"), "Simulate tampering (demo)"));
  return out;
}

function sealReceipt(r) {
  return h("div", { class: "card receipt" }, h("div", { class: "row" }, h("h2", {}, "Sealed: " + r.exam_id), h("span", { class: "spacer" }),
      h("button", { class: "ghost", onclick: () => { state.lastSeal = null; renderPapers(true); } }, "Hide")),
    h("dl", { class: "kv" },
      h("dt", {}, "paper id"), h("dd", { class: "mono" }, r.paper_id),
      h("dt", {}, "what was stored"), h("dd", {}, `encrypted file only (${bytes(r.ciphertext_size || 0)}), plain PDF discarded`),
      h("dt", {}, "fingerprint (SHA3-256)"), h("dd", { class: "mono" }, r.ciphertext_sha3_256_hex),
      h("dt", {}, "blockchain"), h("dd", { class: "mono" }, `${r.blockchain_status} · tx ${r.blockchain_tx_id || "-"}`),
      h("dt", {}, "opens"), h("dd", {}, local(r.release_at_utc))),
    h("a", { class: "button primary", href: `#/paper/${encodeURIComponent(r.paper_id)}` }, icon("eye"), "Open its security view"));
}

function samplePdf(examId) {
  const lines = ["EXAMVAULT - SAMPLE QUESTION PAPER (TEST DATA)", `Exam: ${examId}`, `Generated: ${new Date().toLocaleString()}`, "",
    "Q1. Explain post-quantum key encapsulation (ML-KEM). [10]", "Q2. Why must a release need several custodians? [10]",
    "Q3. How does a hash chain make a log tamper-evident? [10]"].map((t) => t.replace(/[()\\]/g, ""));
  const text = lines.map((t, i) => `BT /F1 ${i ? 12 : 15} Tf 60 ${740 - i * 26} Td (${t}) Tj ET`).join("\n");
  const objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    `<< /Length ${text.length} >>\nstream\n${text}\nendstream`, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"];
  let out = "%PDF-1.4\n"; const off = [];
  objs.forEach((b, i) => { off.push(out.length); out += `${i + 1} 0 obj\n${b}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + off.map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("");
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return new File([out], `${examId}_sample.pdf`, { type: "application/pdf" });
}
const toLocalInput = (d) => { const p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };

function uploadForm() {
  const file = h("input", { type: "file", accept: "application/pdf,.pdf" });
  const exam = h("input", { placeholder: "CS301-ENDSEM", pattern: "[A-Za-z0-9_\\-]{1,64}", required: true });
  const when = h("input", { type: "datetime-local", step: "1", required: true });
  const fileNote = h("span", { class: "muted small" });
  let sample = null;
  state.formDirty = false;
  const dirty = () => { state.formDirty = true; };
  [file, exam, when].forEach((el) => { el.addEventListener("input", dirty); el.addEventListener("change", dirty); });
  const plus = (min) => () => { when.value = toLocalInput(new Date(Date.now() + min * 60000)); dirty(); };
  const genBtn = h("button", { type: "button", onclick: () => {
    sample = samplePdf(exam.value || "SAMPLE-EXAM"); file.value = ""; fileNote.textContent = `using generated ${sample.name} (${bytes(sample.size)})`; dirty();
  } }, icon("file"), "Generate sample paper");
  file.addEventListener("change", () => { sample = null; fileNote.textContent = ""; });
  const submit = h("button", { class: "primary big", type: "submit" }, icon("lock"), "Encrypt & seal");
  return h("div", { class: "card" }, h("h2", {}, "Seal a new paper"),
    h("form", { onsubmit: async (ev) => {
        ev.preventDefault();
        const f = sample || file.files[0];
        if (!f) return banner("Choose a PDF or click Generate sample paper.");
        const fd = new FormData();
        fd.append("file", f); fd.append("exam_id", exam.value);
        fd.append("release_at_utc", new Date(when.value).toISOString().replace(/\.\d{3}Z$/, "Z"));
        await busyBtn(submit, "Encrypting…", async () => {
          try {
            const r = await api("/papers", { method: "POST", body: fd });
            state.lastSeal = { ...r, exam_id: exam.value, release_at_utc: new Date(when.value).toISOString(), ciphertext_size: f.size + 16 };
            banner(`Sealed ${exam.value}: encrypted, signed and registered on the blockchain.`, "ok");
            sample = null; fileNote.textContent = ""; exam.value = ""; file.value = ""; state.formDirty = false;
            await renderPapers(true);
          } catch (e) { banner(e.message); }
        });
      } },
      h("div", { class: "formgrid" },
        h("div", { class: "field" }, h("label", {}, "Question paper (PDF)", file), h("div", { class: "quick" }, h("span", { class: "muted small" }, "or"), genBtn, fileNote)),
        h("div", { class: "field" }, h("label", {}, "Exam ID", exam), h("div", { class: "quick" }, h("span", { class: "muted small" }, "letters, digits, - and _"))),
        h("div", { class: "field" }, h("label", {}, "Release time (your local time)", when),
          h("div", { class: "quick" }, h("span", { class: "muted small" }, "set to now"), h("button", { type: "button", onclick: plus(2) }, "+2 min"), h("button", { type: "button", onclick: plus(5) }, "+5 min"),
            h("button", { type: "button", onclick: plus(60) }, "+1 hour")))),
      h("div", { class: "row" }, submit, h("span", { class: "muted small" }, "The PDF is encrypted in memory; only the encrypted file and a signed manifest are stored."))));
}

// ------------------------------------------------------------ security view
function hexdump(hex, cols = 16) {
  const b = hex.match(/../g) || [], lines = [];
  for (let i = 0; i < b.length; i += cols) {
    const row = b.slice(i, i + cols);
    const ascii = row.map((x) => { const c = parseInt(x, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : "."; }).join("");
    lines.push([h("span", { class: "off" }, i.toString(16).padStart(4, "0") + "  "), row.join(" ").padEnd(cols * 3, " ") + " ", ascii]);
  }
  return h("div", { class: "hex" }, lines.map((l, i) => [l, i < lines.length - 1 ? "\n" : ""]));
}
const CHECK_ICON = { pass: "check", fail: "x", pending: null, running: "clock" };
function checkRow(c, statusOverride) {
  const s = statusOverride || c.status;
  return h("li", { class: "check " + s, "data-id": c.id }, h("div", { class: "st" }, CHECK_ICON[s] ? icon(CHECK_ICON[s]) : ""),
    h("div", {}, h("b", {}, c.label), h("span", {}, c.detail)),
    h("div", { class: "tag" }, { pass: "passed", fail: "failed", pending: "not run", running: "checking…", skip: "skipped" }[s] || s));
}

async function renderPaper(auto = false) {
  const draw = view();
  const id = decodeURIComponent(hashParts()[1] || "");
  const r = await api(`/papers/${encodeURIComponent(id)}/inspect`, { auto });
  const role = state.user.role, bc = r.blockchain || {}, st = r.storage || {}, ct = r.ciphertext || {};
  const released = state.released[id];
  const tampered = r.checks.some((c) => ["signature", "integrity", "signer"].includes(c.id) && c.status === "fail");
  const pRow = { paper_id: id, release_status: r.ready_to_release ? "RELEASABLE" : "", blockchain: bc };

  const approvals = h("div", { class: "bar" + (bc.status === "RELEASED" ? " ok" : "") }, h("i"));
  approvals.firstChild.style.width = Math.min(100, ((bc.approvals || 0) / (bc.threshold || 3)) * 100) + "%";
  const ent = (v, cls) => { const b = h("div", { class: "bar " + (cls || "") }, h("i")); b.firstChild.style.width = (v / 8 * 100) + "%"; return b; };

  draw(
    h("div", { class: "crumb" }, h("a", { href: "#/papers" }, "← Papers")),
    h("div", { class: "pagehead" },
      h("div", {}, h("h1", {}, `${r.exam_id} `, tampered ? badge("TAMPERED", "bad") : r.ready_to_release ? badge("Ready to release", "ok") : badge("Locked", "violet")),
        h("p", { class: "sub" }, h("span", { class: "mono" }, `${r.paper_id} v${r.paper_version}`), ` · sealed ${local(r.created_at_utc)} · opens ${local(r.release_at_utc)}`)),
      h("span", { class: "spacer" }), countdown(r.release_at_utc)),
    released ? releasedCard(released, ct) : null,
    h("div", { class: "grid two" },
      h("div", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "Release checks"), h("span", { class: "spacer" }), h("span", { class: "muted small" }, "evaluated live by the server")),
        h("p", { class: "muted small" }, "Release runs these in order and stops at the first failure. The private key is unlocked only after all six pass."),
        h("ol", { class: "checks", id: "checks" }, r.checks.map((c) => checkRow(c, released && c.id === "decrypt" ? "pass" : null))),
        h("div", { class: "actions", id: "detail-actions" }, paperActions(pRow, role, true))),
      h("div", { class: "card" }, h("h2", {}, "Blockchain record"),
        h("dl", { class: "kv" },
          h("dt", {}, "chain"), h("dd", {}, r.chain_mode === "gateway" ? "Ethereum (Hardhat node) - ExamVault contract" : "simulated (same rules as the contract)"),
          h("dt", {}, "status"), h("dd", {}, badge(bc.status || "NOT ON CHAIN")),
          h("dt", {}, "on-chain id"), h("dd", { class: "mono" }, bc.chain_paper_id || "—"),
          h("dt", {}, "registration tx"), h("dd", { class: "mono" }, bc.tx_id || "(not returned by the contract view)"),
          h("dt", {}, "stored fingerprint"), h("dd", { class: "mono" }, bc.master_hash || "—"),
          h("dt", {}, "release time on-chain"), h("dd", {}, bc.release_at_unix ? local(new Date(bc.release_at_unix * 1000).toISOString()) : "—")),
        h("h3", {}, `Custodian approvals: ${bc.approvals || 0} of ${bc.threshold || 3} needed`), approvals,
        (bc.custodians || []).length ? h("ul", { class: "votes" }, bc.custodians.map((c, i) => h("li", {}, icon("user"), `Custodian ${i + 1}`, h("span", { class: "mono" }, short(c, 20))))) : null,
        h("div", { id: "votes" }))),
    h("div", { class: "grid two" },
      h("div", { class: "card" }, h("h2", {}, "What is actually stored"),
        h("dl", { class: "kv" },
          h("dt", {}, "where"), h("dd", {}, st.backend || "—"),
          h("dt", {}, "location"), h("dd", { class: "mono" }, st.location || "—"),
          h("dt", {}, "AWS encryption"), h("dd", {}, st.server_side_encryption ? [st.server_side_encryption, st.verified_by_aws ? " (reported by S3)" : ""] : "none - local disk (the file is already encrypted)"),
          h("dt", {}, "size"), h("dd", {}, `${bytes(ct.size_bytes)} encrypted (PDF was ${bytes(ct.plaintext_size_bytes)} + 16-byte GCM tag)`)),
        h("h3", {}, "First bytes of the stored file - what a thief would see"), hexdump(ct.first_bytes_hex || ""),
        h("div", { class: "entropy" },
          h("div", { class: "row" }, h("span", {}, "Randomness of the stored file"), h("b", {}, `${ct.entropy_bits_per_byte} / 8 bits per byte`)), ent(ct.entropy_bits_per_byte || 0),
          h("div", { class: "row" }, h("span", { class: "muted" }, "A typical unencrypted PDF"), h("span", { class: "muted" }, "about 5-6 bits per byte")), ent(5.5, "ref")),
        h("p", { class: "muted small" }, "Encrypted data is indistinguishable from random noise. Without the release key (which never leaves the server), this file is useless."),
        canReadEvents() ? h("button", { onclick: (ev) => downloadStolen(id, ev.currentTarget) }, icon("download"), "Download the encrypted file (attacker view)") : null),
      h("div", { class: "card" }, h("h2", {}, "Cryptography used for this paper"),
        h("div", { class: "cryptosteps" }, (r.crypto || []).map((c) => h("div", { class: "cstep" },
          h("div", { class: "alg" }, c.algorithm, h("small", {}, c.step)),
          h("div", {}, h("div", { class: "val" }, c.value, c.preview_hex ? ` · ${c.preview_hex}…` : ""), h("div", { class: "why" }, c.why))))))));
  tickCountdowns();
}

function releasedCard(rel, ct) {
  return h("div", { class: "card released" },
    h("h2", {}, icon("unlock", "icon lg"), "Paper released and decrypted"),
    h("p", {}, "All six checks passed, then the ML-KEM-768 key was unlocked, the AES-256-GCM key derived and the file decrypted. The GCM tag confirmed not a single byte changed."),
    h("div", { class: "versus" },
      h("div", {}, h("h3", {}, "Stored (encrypted)"), hexdump((ct && ct.first_bytes_hex || "").slice(0, 64))),
      h("div", {}, h("h3", {}, "After release (original PDF)"), hexdump(rel.headHex || ""))),
    h("div", { class: "actions" },
      h("a", { class: "button primary big", href: rel.url, target: "_blank", rel: "noopener" }, icon("file"), "Open PDF in a new tab"),
      h("a", { class: "button big", href: rel.url, download: rel.name }, icon("download"), "Download " + rel.name)));
}

async function downloadStolen(id, btn) {
  await busyBtn(btn, "Downloading…", async () => {
    try {
      const res = await api(`/papers/${encodeURIComponent(id)}/ciphertext`, { raw: true });
      const url = URL.createObjectURL(await res.blob());
      const a = h("a", { href: url, download: `${id}_ciphertext.bin` }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      banner("Downloaded the raw encrypted file. Try opening it - it is unreadable without the release key.", "warn");
    } catch (e) { banner(e.message); }
  });
}

// --------------------------------------------------------------- actions
async function releaseFlow(id, btn) {
  if (current() !== "paper") {                       // open the security view, then run the checks there
    location.hash = `#/paper/${encodeURIComponent(id)}`;
    for (let i = 0; i < 60 && !document.getElementById("checks"); i++) await wait(50);
  }
  state.busy = true;
  try {
    const r = await api(`/papers/${encodeURIComponent(id)}/inspect`);
    const list = document.getElementById("checks");
    if (!list) return;
    list.replaceChildren(...r.checks.map((c) => checkRow(c, "pending")));
    const rows = [...list.children];
    let failed = null;
    for (const [i, c] of r.checks.entries()) {
      if (c.id === "decrypt") break;
      rows[i].replaceWith(rows[i] = checkRow(c, "running")); await wait(450);
      rows[i].replaceWith(rows[i] = checkRow(c));
      if (c.status === "fail") { failed = c; break; }
    }
    // Always ask the server: it re-runs every check itself and is the only judge.
    const di = r.checks.findIndex((c) => c.id === "decrypt");
    if (!failed && rows[di]) { rows[di].replaceWith(rows[di] = checkRow(r.checks[di], "running")); }
    try {
      const res = await api(`/papers/${encodeURIComponent(id)}/release`, { method: "POST", raw: true });
      const buf = await res.arrayBuffer();
      const head = [...new Uint8Array(buf.slice(0, 32))].map((x) => x.toString(16).padStart(2, "0")).join("");
      if (state.released[id]) URL.revokeObjectURL(state.released[id].url);
      state.released[id] = { url: URL.createObjectURL(new Blob([buf], { type: "application/pdf" })), name: `${r.exam_id}_${id}.pdf`, headHex: head };
      if (rows[di]) { rows[di].replaceWith(checkRow({ ...r.checks[di], detail: "decrypted and authenticated - the PDF is intact" }, "pass")); }
      await wait(500);
      banner(`Released ${r.exam_id}: every check passed and the paper was decrypted.`, "ok");
    } catch (e) {
      if (rows[di]) rows[di].replaceWith(checkRow(r.checks[di], "skip"));
      banner(`Refused (${e.code || e.status}): ${WHY[e.code] || e.message}`);
    }
  } finally { state.busy = false; }
  await PAGES.paper.render(true);
}

async function demoApprove(id, btn) {
  await busyBtn(btn, "Custodians signing…", async () => {
    try {
      const r = await api(`/_demo/custodians/${encodeURIComponent(id)}/approve`, { method: "POST" });
      banner(`3 of 5 custodians approved on the ${r.chain_mode === "gateway" ? "Ethereum" : "simulated"} blockchain. The release officer can now release it.`, "ok");
      state.lastVotes = { id, votes: r.votes || [] };
    } catch (e) {
      const tooEarly = String(e.message).includes("TooEarly");
      banner(tooEarly ? "The blockchain refused: custodians can only approve AFTER the exam's release time (TooEarly). Wait for the countdown and try again."
                      : `Approval failed: ${e.message}`);
      state.lastVotes = { id, votes: (e.data && e.data.votes) || [] };
    }
  });
  await PAGES[current()].render(true);
  showVotes();
}
function showVotes() {
  const box = document.getElementById("votes"), lv = state.lastVotes;
  if (!box || !lv || !lv.votes.length) return;
  box.replaceChildren(h("h3", {}, "Last approval attempt"), h("ul", { class: "votes" }, lv.votes.map((v) =>
    h("li", { class: v.error ? "bad" : "ok" }, icon(v.error ? "x" : "check"), h("span", { class: "mono" }, short(v.custodian, 18)),
      v.error ? ` refused by contract: ${v.error}` : [" signed approveRelease", v.tx_id ? h("span", { class: "mono" }, " tx " + short(v.tx_id, 18)) : ""]))));
}

async function demoTamper(id, btn) {
  if (!confirm("Simulate an insider changing one byte of this paper's encrypted file?")) return;
  await busyBtn(btn, "Tampering…", async () => {
    try {
      await api(`/_demo/tamper/${encodeURIComponent(id)}`, { method: "POST" });
      banner("Simulated an insider changing ONE byte of the stored encrypted file. The fingerprint check now fails. Next: sign in as the release officer and click Release - it will be refused and the AI will raise a HIGH alert.", "warn");
    } catch (e) { banner(`Tampering demo failed: ${e.message}`); }
  });
  await PAGES[current()].render(true);
}

// ------------------------------------------------------------------- alerts
const REASON = {
  EARLY_RELEASE_PROBING: "Repeated attempts to open a paper before its release time",
  INTEGRITY_FAILURE: "Tampering: a paper failed its signature / fingerprint / decryption check",
  AUTH_FAILURE_BURST: "Many failed logins or requests without a valid session",
  ROLE_PROBING: "Repeated attempts to do things outside the account's role",
  BLOCKED_PAPER_ACCESS: "Attempts to open a frozen or revoked paper",
  OFF_HOURS_BULK_ACCESS: "Many papers accessed late at night",
  HIGH_REQUEST_RATE: "Unusually many requests in 10 minutes",
  REPEATED_DENIALS: "Several refused requests in 10 minutes",
  LEARNED_ATTACK_PATTERN: "Matches attack patterns the Random Forest learned",
  UNUSUAL_BEHAVIOUR: "Unusual compared with normal behaviour (Isolation Forest)",
  AUDIT_LOG_TAMPERED: "The audit log itself was modified - scoring stopped",
};

function alertTable(alerts, withActions) {
  if (!alerts.length) return h("div", { class: "card empty" }, "No alerts.");
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ...["Time", "Severity", "Score", "Who", "Why the AI flagged it", "Status", ""].map((t) => h("th", {}, t)))),
    h("tbody", {}, alerts.map((a) => h("tr", {},
      h("td", {}, local(a.event_time_utc || a.created_at_utc)),
      h("td", {}, badge(a.severity)), h("td", {}, h("b", {}, a.risk_score), h("span", { class: "muted" }, "/100")),
      h("td", {}, h("div", {}, a.actor_id), h("div", { class: "muted small" }, ROLE_NAME[a.actor_role] || a.actor_role)),
      h("td", {}, h("ul", { class: "reasons" }, ...(a.reason_codes || []).map((r) => h("li", {}, h("b", {}, REASON[r] || r), h("div", { class: "muted mono" }, r)))),
        a.suppressed_count ? h("div", { class: "muted small" }, `${a.suppressed_count + 1} related events in this incident${a.escalated_at_seq ? " (escalated)" : ""}`) : null,
        h("details", {}, h("summary", {}, "evidence"), alertDetails(a))),
      h("td", {}, badge(a.status), a.access_action ? h("div", {}, badge("RESTRICTED")) : null),
      h("td", {}, withActions && isAdmin() ? alertActions(a) : null))))));
}

function alertDetails(a) {
  const kv = h("dl", { class: "kv" });
  const add = (k, v) => kv.append(h("dt", {}, k), h("dd", { class: "mono" }, v ?? "—"));
  add("recommended", a.recommended_action); add("event", a.event_type); add("paper", a.paper_id);
  add("audit seq", a.event_seq); add("components", JSON.stringify(a.components || {}));
  (a.top_features || []).forEach((f) => add("feature", `${f.feature} = ${f.value} (+${f.contribution})`));
  if (a.chain_flag) add("on-chain flag", `${a.chain_flag.status} ${a.chain_flag.tx_id || ""}`);
  (a.history || []).forEach((x) => {
    if (x.by === "threatdetect" && !x.severity) return;
    const what = x.by === "threatdetect" ? `escalated to ${x.severity} ${x.risk_score}: ${(x.reason_codes || []).join(", ")}` : `${x.status || ""} ${x.review_note || ""}`;
    add("history", `${x.at_utc} ${x.by}: ${what}`);
  });
  return kv;
}

function alertActions(a) {
  const review = async (status) => {
    const note = status === "CLOSED" ? prompt("Closing note (what was decided and why):") : (prompt("Optional note:") ?? "");
    if (status === "CLOSED" && !note) return;
    try { await api(`/alerts/${a.alert_id}/review`, { method: "POST", body: { status, note } }); banner(`Alert ${status.toLowerCase()}.`, "ok"); route(); }
    catch (e) { banner(e.message); }
  };
  const restrict = async () => {
    const hours = prompt(`Restrict account "${a.actor_id}" for how many hours? (blank = until lifted)`, "24");
    if (hours === null) return;
    if (!confirm(`Restrict ${a.actor_id}? Their sessions end immediately and every request is refused.`)) return;
    try {
      await api(`/alerts/${a.alert_id}/restrict`, { method: "POST", body: { hours: hours ? Number(hours) : null, reason: `alert: ${(a.reason_codes || []).join(",")}` } });
      banner(`${a.actor_id} restricted.`, "ok"); route();
    } catch (e) { banner(e.message); }
  };
  return h("div", { class: "actions" },
    a.status === "NEW" ? h("button", { onclick: () => review("ACKNOWLEDGED") }, "Acknowledge") : null,
    a.status !== "CLOSED" ? h("button", { onclick: () => review("REVIEWING") }, "Reviewing") : null,
    a.status !== "CLOSED" ? h("button", { onclick: () => review("CLOSED") }, "Close") : null,
    !a.access_action && a.recommended_action === "TEMPORARY_RESTRICT" ? h("button", { class: "danger", onclick: restrict }, "Restrict account") : null);
}

async function renderAlerts() {
  const draw = view();
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const sev = params.get("severity") || "", st = params.get("status") || "";
  const { alerts } = await api(`/alerts?severity=${sev}&status=${st}`);
  const sel = (name, value, opts) => h("select", { onchange: (e) => { params.set(name, e.target.value); location.hash = "#/alerts?" + params; } },
    opts.map((o) => { const x = h("option", { value: o }, o || "all"); if (o === value) x.selected = true; return x; }));
  const high = alerts.filter((a) => a.severity === "HIGH" && a.status !== "CLOSED").length;
  draw(h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "AI alerts"),
      h("p", { class: "sub" }, "The AI reads the signed audit log every 2 seconds. Each alert says exactly why it was raised. Restricting an account is always a human decision."))),
    h("div", { class: "grid stats" },
      h("div", { class: "card stat" + (high ? " bad" : "") }, h("div", { class: "label" }, "Open HIGH"), h("div", { class: "value" }, high)),
      h("div", { class: "card stat" }, h("div", { class: "label" }, "Total shown"), h("div", { class: "value" }, alerts.length)),
      h("div", { class: "card stat" }, h("div", { class: "label" }, "Detectors"), h("div", { class: "detail" }, "8 rules · Isolation Forest · Random Forest"))),
    h("div", { class: "row" }, h("label", {}, "Severity", sel("severity", sev, ["", "HIGH", "MEDIUM"])),
      h("label", {}, "Status", sel("status", st, ["", "NEW", "ACKNOWLEDGED", "REVIEWING", "CLOSED"]))),
    h("div", { class: "stack-lg" }, alertTable(alerts, true)));
}

// -------------------------------------------------------------------- audit
async function renderAudit() {
  const draw = view();
  const { events } = await api("/events?limit=300");
  const out = h("span", { class: "muted" });
  const verify = async () => { try { const r = await api("/events/verify"); out.replaceChildren(r.ok ? badge("valid") : badge("invalid"), ` ${r.checked ?? ""} entries: every hash link and ML-DSA signature checked${r.ok ? "" : ` - problem at #${r.bad_seq}: ${r.reason}`}`); } catch (e) { banner(e.message); } };
  const anchor = async () => { try { const r = await api("/events/anchor", { method: "POST" }); const b = r.anchored_batches; banner(b.length ? `Anchored entries ${b[0].first_seq}-${b[b.length - 1].last_seq} on the blockchain (${b[b.length - 1].status}).` : "Nothing new to anchor.", "ok"); } catch (e) { banner(e.message); } };
  const shown = events.filter((e) => e.action !== "AUTO_REFRESH").slice().reverse();
  draw(h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "Audit log"),
      h("p", { class: "sub" }, "Every request and admin action. Each entry contains the hash of the previous one and is signed with ML-DSA-65, so editing or deleting any entry breaks the chain. Batches are anchored on the blockchain as Merkle roots."))),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: verify }, icon("shield"), "Verify signatures & chain"),
      isAdmin() ? h("button", { onclick: anchor }, icon("chain"), "Anchor new entries on-chain") : null, out),
    h("div", { class: "card stack-lg" }, h("ul", { class: "feed" }, shown.slice(0, 150).map((e) => feedItem(e, false)))),
    h("p", { class: "muted small" }, `${events.length - shown.length} automatic dashboard refreshes hidden (still logged and signed).`));
}

// ------------------------------------------------------------------- access
async function renderAccess() {
  const draw = view();
  const { users } = await api("/access/users");
  const { history } = await api("/access/restrictions");
  const act = async (u, kind) => {
    const reason = prompt(kind === "restrict" ? `Reason for restricting ${u.username}:` : `Reason for lifting the restriction on ${u.username}:`);
    if (!reason) return;
    const hours = kind === "restrict" ? prompt("Hours (blank = until lifted):", "24") : null;
    try { await api(`/access/users/${u.username}/${kind}`, { method: "POST", body: { reason, hours: hours ? Number(hours) : null } }); banner("Done.", "ok"); renderAccess(); }
    catch (e) { banner(e.message); }
  };
  const name = h("input", { placeholder: "username", required: true });
  const role = h("select", {}, ["exam_authority", "release_officer", "auditor", "admin"].map((r) => h("option", { value: r }, ROLE_NAME[r])));
  const pw = h("input", { type: "password", placeholder: "initial password (10+ chars)", autocomplete: "new-password", required: true });
  draw(h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "Access control"),
      h("p", { class: "sub" }, "Passwords are stored as scrypt hashes; MFA uses time-based codes. A restricted account is refused on every request and its sessions end immediately."))),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ...["User", "Role", "MFA", "State", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, users.map((u) => h("tr", {},
        h("td", {}, h("b", {}, u.username)), h("td", {}, ROLE_NAME[u.role] || u.role), h("td", {}, u.mfa_enabled ? badge("valid") : badge("off")),
        h("td", {}, u.restriction ? [badge("RESTRICTED"), h("div", { class: "muted small" }, u.restriction.until_utc ? "until " + local(u.restriction.until_utc) : "until lifted")] : (u.locked_until ? badge("LOCKED") : badge("active"))),
        h("td", {}, isAdmin() && u.username !== state.user.username ? (u.restriction ? h("button", { onclick: () => act(u, "unrestrict") }, "Lift restriction") : h("button", { class: "danger", onclick: () => act(u, "restrict") }, "Restrict")) : null)))))),
    isAdmin() ? h("div", { class: "card stack-lg" }, h("h2", {}, "Create account"),
      h("form", { class: "formgrid", onsubmit: async (ev) => {
          ev.preventDefault();
          try { await api("/access/users", { method: "POST", body: { username: name.value, role: role.value, password: pw.value } }); banner(`Account ${name.value} created.`, "ok"); renderAccess(); }
          catch (e) { banner(e.message); }
        } }, h("label", {}, "Username", name), h("label", {}, "Role", role), h("label", {}, "Password", pw),
        h("div", {}, h("button", { class: "primary", type: "submit" }, "Create")))) : null,
    h("h2", { class: "stack-lg" }, "Restriction history"),
    history.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, history.map((r) => h("tr", {},
      h("td", {}, local(r.at_utc)), h("td", {}, badge(r.record === "restrict" ? "RESTRICTED" : "LIFTED")), h("td", {}, r.username),
      h("td", {}, "by ", r.by), h("td", { class: "muted" }, r.reason)))))) : h("div", { class: "card empty" }, "No restrictions yet."));
}

// ------------------------------------------------------------------- system
async function renderSystem() {
  const draw = view();
  const s = await api("/system/health");
  const a = state.arch || {};
  const row = (k, v) => h("tr", {}, h("th", {}, k), h("td", {}, v));
  draw(h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "System health"))),
    h("div", { class: "table-wrap" }, h("table", { class: "kvtable" }, h("tbody", {},
      row("Server", (a.host || {}).cloud === "AWS EC2" ? `AWS EC2 ${a.host.instance_id} (${a.host.instance_type}, ${a.host.region})` : "local machine"),
      row("API", badge(s.api)), row("Storage", s.storage),
      row("Blockchain", [s.chain.mode === "gateway" ? "Ethereum via gateway " : "simulated ", s.chain.reachable ? badge("valid") : badge("ERROR"), s.chain.reachable ? ` · audit anchored to #${s.chain.anchored_events_up_to_seq}` : ` ${s.chain.reason_code || ""}`]),
      row("Release needs custodian approval", s.release_requires_chain ? "yes" : "NO (demo)"),
      row("Audit log", [s.audit_log.ok ? badge("valid") : badge("invalid"), ` ${s.audit_log.checked ?? ""} entries, signatures checked`]),
      row("AI watcher", [s.watcher.running ? badge("running") : badge("off"), ` ${s.watcher.model || ""}`, s.watcher.error ? h("div", { class: "badge bad" }, s.watcher.error) : null,
        s.watcher.log_tampered ? h("div", {}, badge("AUDIT LOG TAMPERED")) : null]),
      row("Last AI poll", local(s.watcher.last_poll_utc)), row("On-chain risk flags", s.watcher.on_chain_flags ? "on" : "off")))));
}

// --------------------------------------------------------------------- boot
window.addEventListener("hashchange", route);
window.addEventListener("DOMContentLoaded", async () => {
  if (state.token) {
    try { const me = await api("/auth/me"); state.user = { username: me.username, role: me.role }; }
    catch (_) { state.token = ""; sessionStorage.removeItem("cc_token"); }
  }
  route();
});
