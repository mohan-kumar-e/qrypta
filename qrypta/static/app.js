"use strict";
// Qrypta UI. Talks ONLY to the local Qrypta process (same origin). All crypto
// runs in that process; this file never touches keys. All untrusted strings
// are rendered with textContent (no innerHTML of user data -> no XSS).

const CSRF = document.querySelector('meta[name="qrypta-csrf"]').content;
const $ = (id) => document.getElementById(id);
let mode = "unlock", me = null, peer = null, contacts = [], lastSig = "", pollTimer = null;

async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-Qrypta-CSRF": CSRF } };
  const r = await fetch(path, opt);
  let data = {};
  try { data = await r.json(); } catch (_) { /* empty */ }
  if (!r.ok || data.ok === false) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const fmtDay = (ts) => new Date(ts * 1000).toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
function status(msg, ok = false) { const s = $("auth-status"); s.textContent = msg; s.className = "status " + (ok ? "ok" : "err"); }

// ------------------------------------------------------------------ auth
document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
  t.classList.add("active");
  mode = t.dataset.mode;
  $("auth-btn").textContent = mode === "create" ? "Generate keys & register" : "Unlock vault";
  status("");
}));

$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("username").value.trim().toLowerCase(), password = $("password").value;
  $("auth-btn").disabled = true;
  status(mode === "create" ? "Generating ML-KEM-768 + ML-DSA-65 identity..." : "Deriving vault key (scrypt)...", true);
  try {
    await api(mode === "create" ? "/api/create" : "/api/unlock", { username, password });
    $("password").value = "";
    await enterChat();
  } catch (err) { status(err.message); }
  finally { $("auth-btn").disabled = false; }
});

async function boot() {
  const s = await api("/api/state");
  if (s.unlocked) return enterChat();
  if (s.local_identities.length) {
    $("local-ids").textContent = "Identities on this device: " + s.local_identities.join(", ");
    $("username").value = s.local_identities[0];
  } else {
    document.querySelector('.tab[data-mode="create"]').click();
  }
}

async function enterChat() {
  const s = await api("/api/state");
  me = s.username;
  $("me-name").textContent = me;
  $("me-avatar").textContent = me[0].toUpperCase();
  $("me-fp").textContent = s.fingerprint.split(" ").slice(0, 4).join(" ");
  $("me-fp").title = "Your identity fingerprint: " + s.fingerprint;
  $("auth-view").classList.remove("active");
  $("chat-view").classList.add("active");
  await refreshContacts();
  clearInterval(pollTimer);
  pollTimer = setInterval(tick, 1500);
}

$("lock-btn").addEventListener("click", async () => {
  await api("/api/lock", {});
  clearInterval(pollTimer);
  location.reload();
});

// ------------------------------------------------------------------ contacts
async function refreshContacts() {
  const d = await api("/api/contacts");
  contacts = d.contacts;
  renderContacts();
  const changed = contacts.find((c) => c.changed && c.username === peer);
  const w = $("key-warning");
  if (changed) {
    w.textContent = `${peer}'s identity key has CHANGED. Sending is blocked until you compare safety numbers and accept the new key.`;
    w.classList.remove("hidden");
  } else w.classList.add("hidden");
}

function renderContacts() {
  const q = $("search").value.trim().toLowerCase();
  const box = $("contacts");
  box.replaceChildren();
  contacts.filter((c) => c.username.includes(q))
    .sort((a, b) => (b.last_ts - a.last_ts) || a.username.localeCompare(b.username))
    .forEach((c) => {
      const row = el("div", "contact" + (c.username === peer ? " active" : ""));
      const av = el("div", "avatar", c.username[0].toUpperCase());
      if (c.online) av.appendChild(el("span", "online-dot"));
      const meta = el("div", "meta");
      const name = el("div", "bold", c.username);
      if (c.changed) name.appendChild(el("span", "tag bad", "key changed"));
      else if (c.verified) name.appendChild(el("span", "tag ok", "verified"));
      meta.append(name, el("div", "last", c.last || (c.online ? "online" : "")));
      row.append(av, meta);
      row.addEventListener("click", () => openChat(c.username));
      box.appendChild(row);
    });
  if (!contacts.length) box.appendChild(el("p", "muted small", "No other users yet. Open a second client and create another identity."));
}
$("search").addEventListener("input", renderContacts);

// ------------------------------------------------------------------ chat
async function openChat(user) {
  peer = user; lastSig = "";
  $("peer-name").textContent = user;
  ["e2ee-badge", "verify-btn", "inspect-btn"].forEach((id) => $(id).classList.remove("hidden"));
  $("msg-input").disabled = false; $("send-btn").disabled = false; $("msg-input").focus();
  renderContacts();
  await refreshContacts();
  await loadConversation(true);
}

async function loadConversation(markRead) {
  if (!peer) return;
  const d = await api(`/api/conversation/${encodeURIComponent(peer)}${markRead ? "?read=1" : ""}`);
  const sig = JSON.stringify(d.messages.map((m) => [m.id, m.receipt]));
  if (sig === lastSig) return;
  lastSig = sig;
  const box = $("messages");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  box.replaceChildren();
  if (!d.messages.length) {
    const e = el("div", "empty");
    e.append(el("div", "empty-icon", "Q"), el("p", "", `No messages with ${peer} yet. Say hello. It will be sealed with ML-KEM-768.`));
    box.appendChild(e);
    return;
  }
  let day = "";
  d.messages.forEach((m) => {
    const dd = fmtDay(m.ts);
    if (dd !== day) { day = dd; box.appendChild(el("div", "day", dd)); }
    const out = m.from === me;
    const b = el("div", "msg " + (out ? "out" : "in"));
    b.appendChild(el("div", "", m.text));
    const foot = el("div", "foot");
    foot.appendChild(el("span", "", fmtTime(m.ts)));
    foot.appendChild(el("span", "", m.verified_sig ? "signed ✓" : "signature failed"));
    if (out) {
      const t = el("span", "tick" + (m.receipt === "read" ? " read" : ""), m.receipt === "sent" ? "✓" : "✓✓");
      t.title = m.receipt;
      foot.appendChild(t);
    }
    b.appendChild(foot);
    b.title = "Click to inspect the encryption of this message";
    b.addEventListener("click", () => showInspector(m));
    box.appendChild(b);
  });
  if (atBottom || markRead) box.scrollTop = box.scrollHeight;
}

$("composer").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = $("msg-input"), text = input.value.trim();
  if (!text || !peer) return;
  input.disabled = true;
  try {
    const d = await api("/api/send", { to: peer, text });
    input.value = "";
    await loadConversation(false);
    showInspector(d.message, true);
  } catch (err) { alert("Not sent: " + err.message); }
  finally { input.disabled = false; input.focus(); }
});

async function tick() {
  try {
    const s = await api("/api/state");
    if (!s.unlocked) return location.reload();
    $("relay-dot").className = "dot " + (s.relay_error ? "bad" : "ok");
    $("relay-text").textContent = s.relay_error ? "relay unreachable, retrying..." : "relay connected";
    await refreshContacts();
    await loadConversation(document.hasFocus());
  } catch (_) { /* transient */ }
}

// ------------------------------------------------------------------ inspector
function kv(k, v) { const d = el("div", "kv"); d.append(el("span", "", k), el("span", "", String(v))); return d; }
function showInspector(m, quiet) {
  if (quiet && $("inspector").classList.contains("hidden")) return;
  const c = m.crypto || {};
  const body = $("inspector-body");
  body.replaceChildren(
    kv("Message ID", m.id),
    kv("Direction", m.from === me ? `you → ${m.to}` : `${m.from} → you`),
    kv("Protocol", c.protocol),
    kv("Key exchange", (c.suites || [])[0]),
    kv("Signature", (c.suites || [])[1] + (m.verified_sig ? "  ✓ both verified" : "")),
    kv("Cipher", (c.suites || [])[2]),
    kv("ML-KEM ciphertext", `${c.mlkem_ciphertext_bytes} bytes`),
    kv("ML-DSA signature", `${c.mldsa_signature_bytes} bytes`),
    kv("Whole envelope", `${c.envelope_bytes} bytes (padded to hide length)`),
    kv("Recipient prekey", c.prekey_id),
    kv("One-time prekey", c.one_time_prekey ? "yes, destroyed after reading (forward secrecy)" : "no (signed prekey only)"),
    kv("What the relay stores", c.body_preview),
  );
  $("inspector").classList.remove("hidden");
}
$("inspect-btn").addEventListener("click", () => {
  const msgs = document.querySelectorAll(".msg");
  if (msgs.length) msgs[msgs.length - 1].click();
  else { $("inspector-body").replaceChildren(el("p", "muted", "Send or receive a message to inspect it.")); $("inspector").classList.remove("hidden"); }
});
$("close-inspector").addEventListener("click", () => $("inspector").classList.add("hidden"));

// ------------------------------------------------------------------ safety numbers
$("verify-btn").addEventListener("click", async () => {
  try {
    const s = await api(`/api/safety/${encodeURIComponent(peer)}`);
    $("sn-peer").textContent = peer;
    $("sn-number").textContent = s.safety_number;
    $("sn-mine").textContent = s.my_fingerprint;
    $("sn-theirs").textContent = s.their_fingerprint;
    $("sn-verify").textContent = s.verified ? "Mark as unverified" : "Mark as verified";
    $("sn-verify").dataset.v = s.verified ? "0" : "1";
    $("sn-accept").classList.toggle("hidden", !s.changed);
    $("modal").classList.remove("hidden");
  } catch (err) { alert(err.message); }
});
$("sn-close").addEventListener("click", () => $("modal").classList.add("hidden"));
$("sn-verify").addEventListener("click", async () => {
  await api(`/api/verify/${encodeURIComponent(peer)}`, { verified: $("sn-verify").dataset.v === "1" });
  $("modal").classList.add("hidden"); refreshContacts();
});
$("sn-accept").addEventListener("click", async () => {
  await api(`/api/accept-key/${encodeURIComponent(peer)}`, {});
  $("modal").classList.add("hidden"); refreshContacts();
});
$("rotate-btn").addEventListener("click", async () => {
  try { const d = await api("/api/rotate", {}); alert("New signed prekey published: " + d.prekey.id); }
  catch (err) { alert(err.message); }
});

boot().catch((e) => status(e.message));
