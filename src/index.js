/**
 * Realot Inbox — Cloudflare Worker (one file, no build step).
 *
 *  PUBLIC (used by the hub's "Report a bug" page and the announcements bell)
 *    POST /api/feedback            bug report / idea, optional image or short video (multipart)
 *    GET  /api/developer-messages  your announcements  [{id,title,message,createdAt}]
 *    GET  /health
 *
 *  PRIVATE (the developer website; EVERYTHING needs your secret password)
 *    GET  /                        login page, or the inbox once you are signed in
 *    /admin/api/...                used by that page only
 *
 *  Storage: D1 database (binding DB) for text, KV namespace (binding MEDIA) for attachments.
 *  Secrets / variables: see README.md.
 *
 *  Never indexed by search engines: every response carries X-Robots-Tag: noindex.
 */

const MAX_MESSAGE = 10000;
const IMAGE_MAX = 10 * 1024 * 1024;
const VIDEO_MAX = 25 * 1024 * 1024;
const REQUEST_MAX = VIDEO_MAX + 512 * 1024;
const CATEGORIES = ["bug", "improvement", "engine_feature"];
const STATUSES = ["new", "read", "resolved"];
const SESSION_TTL_S = 12 * 60 * 60;
const COOKIE = "__Host-realot_inbox";
const LOGIN_MAX_FAILS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const REPORT_MAX_PER_WINDOW = 5;
const REPORT_WINDOW_MS = 10 * 60 * 1000;
const EPOCH = "1970-01-01T00:00:00.000Z";

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, category TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new', created_at TEXT NOT NULL, media_kind TEXT, media_type TEXT, media_name TEXT, media_size INTEGER, ip_hash TEXT)",
  "CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC)",
  "CREATE INDEX IF NOT EXISTS idx_reports_ip ON reports(ip_hash, created_at)",
  "CREATE TABLE IF NOT EXISTS announcements (id TEXT PRIMARY KEY, title TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS login_fails (ip_hash TEXT NOT NULL, at INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_login_fails ON login_fails(ip_hash, at)",
];

// ------------------------------------------------------------------ helpers

const enc = new TextEncoder();

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a, b) {
  a = String(a);
  b = String(b);
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

function randomId(bytes = 9) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return b64url(a).replace(/[-_]/g, "x").toLowerCase();
}

function clean(value, max) {
  return String(value == null ? "" : value).replace(/\u0000/g, "").slice(0, max);
}

/** What a file really is, judged by its first bytes (never its name or declared type). */
function sniff(b) {
  const at = (i, ...v) => v.every((x, k) => b[i + k] === x);
  if (at(0, 0xff, 0xd8, 0xff)) return { type: "image/jpeg", kind: "image" };
  if (at(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return { type: "image/png", kind: "image" };
  if (at(0, 0x47, 0x49, 0x46, 0x38)) return { type: "image/gif", kind: "image" };
  if (at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50)) return { type: "image/webp", kind: "image" };
  if (at(4, 0x66, 0x74, 0x79, 0x70)) return { type: "video/mp4", kind: "video" };
  if (at(0, 0x1a, 0x45, 0xdf, 0xa3)) return { type: "video/webm", kind: "video" };
  return null;
}

function parseOrigins(env) {
  return String(env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean);
}

function originAllowed(origin, env) {
  const list = parseOrigins(env);
  if (list.includes("*")) return true;
  if (!origin) return false;
  if (list.includes(origin)) return true;
  return list.some((entry) => {
    const m = /^(https?:\/\/)\*\.([^/*]+)$/.exec(entry);
    if (!m) return false;
    try {
      const u = new URL(origin);
      return u.protocol + "//" === m[1] && u.hostname.endsWith("." + m[2]) && !u.port;
    } catch (_) {
      return false;
    }
  });
}

function publicCors(request, env) {
  const origin = request.headers.get("Origin");
  if (origin && !originAllowed(origin, env)) return null;
  const list = parseOrigins(env);
  return {
    "Access-Control-Allow-Origin": list.includes("*") || !origin ? "*" : origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

const SECURITY_HEADERS = {
  "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "cross-origin",
};

function withSecurity(res, extra) {
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) out.headers.set(k, v);
  if (extra) for (const [k, v] of Object.entries(extra)) out.headers.set(k, v);
  return out;
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers },
  });
}

function html(body, status, nonce) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    },
  });
}

const schemaDone = new WeakSet();
async function ensureSchema(env) {
  if (schemaDone.has(env.DB)) return;
  await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s)));
  schemaDone.add(env.DB);
}

async function ipHash(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return (await sha256Hex("ip|" + ip + "|" + (env.ADMIN_PASSWORD || ""))).slice(0, 32);
}

// ------------------------------------------------------------------ sessions

async function sessionKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode("realot-inbox-session|" + env.ADMIN_PASSWORD));
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function sign(env, data) {
  return b64url(await crypto.subtle.sign("HMAC", await sessionKey(env), enc.encode(data)));
}

async function makeSessionCookie(env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_S;
  const payload = exp + "." + randomId(12);
  const value = payload + "." + (await sign(env, payload));
  return COOKIE + "=" + value + "; Path=/; Max-Age=" + SESSION_TTL_S + "; HttpOnly; Secure; SameSite=Strict";
}

function clearCookie() {
  return COOKIE + "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict";
}

async function isSignedIn(request, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const header = request.headers.get("Cookie") || "";
  const m = new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)").exec(header);
  if (!m) return false;
  const parts = m[1].split(".");
  if (parts.length !== 3) return false;
  if (!(Number(parts[0]) > Date.now() / 1000)) return false;
  return safeEqual(parts[2], await sign(env, parts[0] + "." + parts[1]));
}

async function passwordMatches(input, env) {
  const [a, b] = await Promise.all([sha256Hex("pw|" + input), sha256Hex("pw|" + env.ADMIN_PASSWORD)]);
  return safeEqual(a, b);
}

function sameOriginWrite(request) {
  // Cookie is SameSite=Strict already; this is a second wall against cross-site posts.
  if (request.headers.get("X-Requested-With") !== "realot-inbox") return false;
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

// -------------------------------------------------------------- public API

async function handleFeedback(request, env, cors) {
  if (!env.DB) return json({ error: "not_configured", detail: "The DB binding is missing." }, 503, cors);
  const length = parseInt(request.headers.get("Content-Length") || "0", 10);
  if (length > REQUEST_MAX) return json({ error: "too_large" }, 413, cors);
  if (!/^multipart\/form-data/i.test(request.headers.get("Content-Type") || "")) return json({ error: "bad_request" }, 400, cors);
  await ensureSchema(env);

  const iph = await ipHash(request, env);
  const since = new Date(Date.now() - REPORT_WINDOW_MS).toISOString();
  const recent = await env.DB.prepare("SELECT COUNT(*) AS c FROM reports WHERE ip_hash = ? AND created_at > ?").bind(iph, since).first();
  if (recent && recent.c >= REPORT_MAX_PER_WINDOW) return json({ error: "slow_down" }, 429, cors);

  let form;
  try {
    form = await request.formData();
  } catch (_) {
    return json({ error: "bad_request" }, 400, cors);
  }
  if (String(form.get("website") || "").trim() !== "") return json({ ok: true }, 200, cors); // bot trap

  const category = String(form.get("category") || "");
  if (!CATEGORIES.includes(category)) return json({ error: "bad_category" }, 400, cors);
  const message = clean(form.get("message"), MAX_MESSAGE + 1).replace(/\r\n?/g, "\n").trim();
  if (message.length > MAX_MESSAGE) return json({ error: "message_too_long" }, 400, cors);

  const file = form.get("media");
  const hasFile = file && typeof file === "object" && typeof file.arrayBuffer === "function" && file.size > 0;
  if (!hasFile && message.length < 3) return json({ error: "empty" }, 400, cors);

  const id = randomId(9);
  let media = null;
  if (hasFile) {
    if (!env.MEDIA) return json({ error: "attachments_unavailable" }, 503, cors);
    if (file.size > VIDEO_MAX) return json({ error: "file_too_large" }, 413, cors);
    const found = sniff(new Uint8Array(await file.slice(0, 16).arrayBuffer()));
    if (!found) return json({ error: "bad_file_type" }, 415, cors);
    if (file.size > (found.kind === "image" ? IMAGE_MAX : VIDEO_MAX)) return json({ error: "file_too_large" }, 413, cors);
    const name = clean(file.name || "upload", 100).replace(/[^\w.\- ]+/g, "_") || "upload";
    await env.MEDIA.put("m:" + id, await file.arrayBuffer());
    media = { kind: found.kind, type: found.type, name, size: file.size };
  }

  try {
    await env.DB.prepare(
      "INSERT INTO reports (id, category, message, status, created_at, media_kind, media_type, media_name, media_size, ip_hash) VALUES (?,?,?,?,?,?,?,?,?,?)"
    )
      .bind(id, category, message, "new", new Date().toISOString(), media && media.kind, media && media.type, media && media.name, media && media.size, iph)
      .run();
  } catch (err) {
    if (media) await env.MEDIA.delete("m:" + id).catch(() => {});
    throw err;
  }
  return json({ ok: true, id }, 200, cors);
}

async function handleAnnouncements(request, env, cors) {
  if (!env.DB) return json({ error: "not_configured" }, 503, cors);
  await ensureSchema(env);
  const url = new URL(request.url);
  let after = url.searchParams.get("after") || EPOCH;
  if (Number.isNaN(Date.parse(after))) after = EPOCH;
  const limit = Math.min(100, Math.max(1, parseInt(url.searchParams.get("limit") || "30", 10) || 30));
  const { results } = await env.DB.prepare("SELECT id, title, message, created_at FROM announcements WHERE created_at > ? ORDER BY created_at DESC LIMIT ?").bind(after, limit).all();
  const items = (results || []).map((r) => ({ id: r.id, title: r.title, message: r.message, createdAt: r.created_at }));
  return json(items, 200, { ...cors, "Cache-Control": "public, max-age=30" });
}

// --------------------------------------------------------------- admin API

async function listReports(env, url) {
  const where = [];
  const args = [];
  const status = url.searchParams.get("status");
  if (STATUSES.includes(status)) { where.push("status = ?"); args.push(status); }
  const category = url.searchParams.get("category");
  if (CATEGORIES.includes(category)) { where.push("category = ?"); args.push(category); }
  const q = (url.searchParams.get("q") || "").trim().slice(0, 100);
  if (q) { where.push("message LIKE ? ESCAPE '\\'"); args.push("%" + q.replace(/[\\%_]/g, "\\$&") + "%"); }
  const before = url.searchParams.get("before");
  if (before && !Number.isNaN(Date.parse(before))) { where.push("created_at < ?"); args.push(before); }
  const limit = Math.min(100, Math.max(1, parseInt(url.searchParams.get("limit") || "50", 10) || 50));
  const sql =
    "SELECT id, category, status, created_at, substr(message, 1, 160) AS preview, media_kind FROM reports" +
    (where.length ? " WHERE " + where.join(" AND ") : "") +
    " ORDER BY created_at DESC LIMIT ?";
  const { results } = await env.DB.prepare(sql).bind(...args, limit).all();
  const counts = { new: 0, read: 0, resolved: 0 };
  const c = await env.DB.prepare("SELECT status, COUNT(*) AS c FROM reports GROUP BY status").all();
  for (const r of c.results || []) if (r.status in counts) counts[r.status] = r.c;
  return { items: results || [], counts };
}

function statusWarnings(env) {
  const w = [];
  if (!env.DB) w.push("The DB binding is missing: nothing can be saved. Add a D1 binding named DB.");
  if (!env.MEDIA) w.push("The MEDIA binding is missing: screenshots and videos are rejected. Add a KV binding named MEDIA.");
  if (String(env.ADMIN_PASSWORD || "").length < 12) w.push("Your admin password is short. Use 12 or more characters (a long phrase is best).");
  if (!parseOrigins(env).length) w.push("ALLOWED_ORIGINS is empty: no website can send reports yet. Add your hub's address.");
  return w;
}

async function adminApi(request, env, path) {
  const method = request.method;
  if (method !== "GET" && !sameOriginWrite(request)) return json({ error: "forbidden" }, 403);
  if (!env.DB) return json({ error: "The DB binding is missing." }, 503);
  await ensureSchema(env);
  const url = new URL(request.url);
  let m;

  if (path === "/admin/api/status" && method === "GET") return json({ ok: true, warnings: statusWarnings(env) });

  if (path === "/admin/api/reports" && method === "GET") return json(await listReports(env, url));

  if ((m = /^\/admin\/api\/reports\/([a-z0-9]+)(\/media)?$/.exec(path))) {
    const id = m[1];
    const row = await env.DB.prepare("SELECT * FROM reports WHERE id = ?").bind(id).first();
    if (!row) return json({ error: "not_found" }, 404);

    if (m[2] && method === "GET") {
      if (!row.media_kind || !env.MEDIA) return json({ error: "no_media" }, 404);
      const data = await env.MEDIA.get("m:" + id, { type: "arrayBuffer" });
      if (!data) return json({ error: "media_missing" }, 404);
      const total = data.byteLength;
      const headers = {
        "Content-Type": row.media_type,
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "Cache-Control": "private, max-age=3600",
        "Accept-Ranges": "bytes",
        "Content-Disposition": 'inline; filename="' + String(row.media_name || "file").replace(/"/g, "") + '"',
      };
      const range = /^bytes=(\d*)-(\d*)$/.exec(request.headers.get("Range") || "");
      if (range && (range[1] || range[2])) {
        let start = range[1] === "" ? Math.max(0, total - Number(range[2])) : Number(range[1]);
        let end = range[1] === "" || range[2] === "" ? total - 1 : Math.min(total - 1, Number(range[2]));
        if (start > end || start >= total) return new Response(null, { status: 416, headers: { "Content-Range": "bytes */" + total } });
        return new Response(data.slice(start, end + 1), { status: 206, headers: { ...headers, "Content-Range": "bytes " + start + "-" + end + "/" + total, "Content-Length": String(end - start + 1) } });
      }
      return new Response(data, { status: 200, headers: { ...headers, "Content-Length": String(total) } });
    }

    if (!m[2] && method === "GET") {
      return json({ id: row.id, category: row.category, status: row.status, createdAt: row.created_at, message: row.message, mediaKind: row.media_kind, mediaType: row.media_type, mediaName: row.media_name, mediaSize: row.media_size });
    }
    if (!m[2] && method === "POST") {
      const body = await request.json().catch(() => ({}));
      if (!STATUSES.includes(body.status)) return json({ error: "bad_status" }, 400);
      await env.DB.prepare("UPDATE reports SET status = ? WHERE id = ?").bind(body.status, id).run();
      return json({ ok: true });
    }
    if (!m[2] && method === "DELETE") {
      await env.DB.prepare("DELETE FROM reports WHERE id = ?").bind(id).run();
      if (env.MEDIA && row.media_kind) await env.MEDIA.delete("m:" + id).catch(() => {});
      return json({ ok: true });
    }
  }

  if (path === "/admin/api/purge" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    if (body.status !== "resolved") return json({ error: "Only resolved reports can be purged." }, 400);
    const { results } = await env.DB.prepare("SELECT id, media_kind FROM reports WHERE status = 'resolved'").all();
    for (const r of results || []) if (env.MEDIA && r.media_kind) await env.MEDIA.delete("m:" + r.id).catch(() => {});
    await env.DB.prepare("DELETE FROM reports WHERE status = 'resolved'").run();
    return json({ ok: true, deleted: (results || []).length });
  }

  if (path === "/admin/api/announcements" && method === "GET") {
    const { results } = await env.DB.prepare("SELECT id, title, message, created_at FROM announcements ORDER BY created_at DESC LIMIT 200").all();
    return json({ items: (results || []).map((r) => ({ id: r.id, title: r.title, message: r.message, createdAt: r.created_at })) });
  }
  if (path === "/admin/api/announcements" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    const title = clean(body.title, 200).trim();
    const message = clean(body.message, 5000).trim();
    if (!title || !message) return json({ error: "Title and message are both required." }, 400);
    const id = randomId(9);
    await env.DB.prepare("INSERT INTO announcements (id, title, message, created_at) VALUES (?,?,?,?)").bind(id, title, message, new Date().toISOString()).run();
    return json({ ok: true, id });
  }
  if ((m = /^\/admin\/api\/announcements\/([a-z0-9]+)$/.exec(path)) && method === "DELETE") {
    await env.DB.prepare("DELETE FROM announcements WHERE id = ?").bind(m[1]).run();
    return json({ ok: true });
  }
  return json({ error: "not_found" }, 404);
}

// ------------------------------------------------------------------- login

async function handleLogin(request, env) {
  if (!env.ADMIN_PASSWORD) return json({ error: "The ADMIN_PASSWORD secret is not set in Cloudflare yet." }, 503);
  if (!env.DB) return json({ error: "The DB binding is missing." }, 503);
  if (!sameOriginWrite(request)) return json({ error: "forbidden" }, 403);
  await ensureSchema(env);

  const iph = await ipHash(request, env);
  const since = Date.now() - LOGIN_WINDOW_MS;
  await env.DB.prepare("DELETE FROM login_fails WHERE at < ?").bind(Date.now() - 24 * 3600 * 1000).run();
  const mine = await env.DB.prepare("SELECT COUNT(*) AS c FROM login_fails WHERE ip_hash = ? AND at > ?").bind(iph, since).first();
  const all = await env.DB.prepare("SELECT COUNT(*) AS c FROM login_fails WHERE at > ?").bind(since).first();
  if ((mine && mine.c >= LOGIN_MAX_FAILS) || (all && all.c >= 100)) {
    return json({ error: "Too many wrong passwords. Wait 15 minutes and try again." }, 429, { "Retry-After": "900" });
  }

  const body = await request.json().catch(() => ({}));
  const ok = typeof body.password === "string" && body.password.length <= 500 && (await passwordMatches(body.password, env));
  if (!ok) {
    await env.DB.prepare("INSERT INTO login_fails (ip_hash, at) VALUES (?, ?)").bind(iph, Date.now()).run();
    await new Promise((r) => setTimeout(r, 600));
    return json({ error: "Wrong password." }, 401);
  }
  await env.DB.prepare("DELETE FROM login_fails WHERE ip_hash = ?").bind(iph).run();
  return json({ ok: true }, 200, { "Set-Cookie": await makeSessionCookie(env) });
}

// ------------------------------------------------------------------- pages

const BASE_CSS = `
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#121212;--panel:#1c1c1e;--panel2:#242427;--edge:rgba(255,255,255,.09);--text:#ececf0;--muted:#9a9aa6;--accent:#5aa0ff;--bad:#ff7a7a;--ok:#5ac17a;--warn:#e0b25a}
html{-webkit-text-size-adjust:100%}
body{background:var(--bg);color:var(--text);font:15px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh;-webkit-font-smoothing:antialiased}
button,input,textarea,select{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
`;

function loginPage(nonce, notice) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet"><title>Sign in</title>
<style nonce="${nonce}">${BASE_CSS}
body{display:grid;place-items:center;padding:20px}
.card{width:100%;max-width:380px;background:var(--panel);border:1px solid var(--edge);border-radius:14px;padding:28px}
h1{font-size:19px;margin-bottom:4px}p{color:var(--muted);font-size:13.5px;margin-bottom:18px}
label{display:block;font-size:12.5px;color:var(--muted);margin-bottom:6px}
input{width:100%;background:var(--bg);border:1px solid var(--edge);border-radius:9px;padding:11px 12px}
input:focus{border-color:var(--accent);outline:none}
button{width:100%;margin-top:14px;background:var(--accent);color:#07101f;border:0;border-radius:9px;padding:11px;font-weight:600}
button[disabled]{opacity:.6;cursor:default}
.err{color:var(--bad);font-size:13px;min-height:20px;margin-top:10px}
.notice{background:#2a2410;border:1px solid #5a4a1a;color:var(--warn);border-radius:8px;padding:9px 11px;font-size:12.5px;margin-bottom:14px}
</style></head><body>
<form class="card" id="f" autocomplete="off">
<h1>Private area</h1><p>Enter the password to continue.</p>
${notice ? '<div class="notice">' + notice + "</div>" : ""}
<label for="pw">Password</label>
<input id="pw" type="password" autocomplete="current-password" autofocus required>
<button id="go" type="submit">Sign in</button>
<div class="err" id="err" role="alert"></div>
</form>
<script nonce="${nonce}">
document.getElementById("f").addEventListener("submit",function(e){
 e.preventDefault();
 var go=document.getElementById("go"),err=document.getElementById("err");
 go.disabled=true;err.textContent="";
 fetch("/admin/login",{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"realot-inbox"},body:JSON.stringify({password:document.getElementById("pw").value})})
 .then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d}})})
 .then(function(x){if(x.ok){location.reload()}else{err.textContent=x.d.error||"Could not sign in.";go.disabled=false;document.getElementById("pw").select()}})
 .catch(function(){err.textContent="Could not reach the server.";go.disabled=false});
});
</script></body></html>`;
}

function dashboardPage(nonce) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet"><title>Inbox</title>
<style nonce="${nonce}">${BASE_CSS}
header{display:flex;align-items:center;gap:14px;padding:10px 16px;border-bottom:1px solid var(--edge);background:var(--panel);position:sticky;top:0;z-index:5}
header h1{font-size:16px;flex:1}
.tab{background:none;border:0;color:var(--muted);padding:7px 11px;border-radius:8px}
.tab[aria-selected=true]{background:var(--panel2);color:var(--text)}
.ghost{background:none;border:1px solid var(--edge);border-radius:8px;padding:6px 11px;color:var(--muted)}
.ghost:hover{color:var(--text)}
#warn{display:none;background:#2a2410;border-bottom:1px solid #5a4a1a;color:var(--warn);padding:9px 16px;font-size:13px}
main{display:grid;grid-template-columns:minmax(300px,380px) 1fr;height:calc(100vh - 54px)}
.col{overflow:auto;min-height:0}
#listcol{border-right:1px solid var(--edge)}
.filters{padding:12px;display:flex;flex-wrap:wrap;gap:6px;border-bottom:1px solid var(--edge);position:sticky;top:0;background:var(--bg);z-index:2}
.chip{background:var(--panel);border:1px solid var(--edge);border-radius:99px;padding:4px 11px;font-size:12.5px;color:var(--muted)}
.chip[aria-pressed=true]{background:var(--accent);border-color:var(--accent);color:#07101f;font-weight:600}
.filters input,.filters select{background:var(--panel);border:1px solid var(--edge);border-radius:8px;padding:6px 9px;font-size:13px;flex:1;min-width:110px}
.item{display:block;width:100%;text-align:left;background:none;border:0;border-bottom:1px solid var(--edge);padding:12px 14px}
.item:hover,.item[aria-current=true]{background:var(--panel)}
.item .top{display:flex;gap:8px;align-items:center;font-size:12px;color:var(--muted);margin-bottom:3px}
.item .pv{font-size:13.5px;color:var(--text);overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;word-break:break-word}
.dot{width:8px;height:8px;border-radius:50%;background:var(--accent);flex:none}
.dot.read,.dot.resolved{background:transparent;border:1px solid var(--muted)}
.dot.resolved{background:var(--ok);border-color:var(--ok)}
.tag{font-size:11px;border-radius:5px;padding:1px 6px;background:var(--panel2);color:var(--muted)}
.tag.bug{color:#ff9a9a}.tag.improvement{color:#9ad0ff}.tag.engine_feature{color:#c9a8ff}
#detail{padding:22px 26px;max-width:860px}
.empty{color:var(--muted);padding:40px 20px;text-align:center}
.meta{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;font-size:13px;color:var(--muted)}
.msg{white-space:pre-wrap;word-break:break-word;background:var(--panel);border:1px solid var(--edge);border-radius:10px;padding:14px 16px;margin-bottom:12px}
.box{background:var(--panel);border:1px solid var(--edge);border-radius:10px;padding:10px 14px;margin-bottom:10px;font-size:13px;word-break:break-word}
.box b{color:var(--muted);font-weight:500;display:block;font-size:11.5px;margin-bottom:2px}
.media{max-width:100%;max-height:520px;border-radius:10px;border:1px solid var(--edge);background:#000;margin-bottom:12px;display:block}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.btn{background:var(--panel2);border:1px solid var(--edge);border-radius:8px;padding:8px 14px}
.btn:hover{border-color:var(--accent)}
.btn.primary{background:var(--accent);color:#07101f;border-color:var(--accent);font-weight:600}
.btn.danger{color:var(--bad)}
.ann{max-width:760px;margin:0 auto;padding:22px 18px}
.ann h2{font-size:16px;margin-bottom:10px}
.ann input,.ann textarea{width:100%;background:var(--panel);border:1px solid var(--edge);border-radius:9px;padding:10px 12px;margin-bottom:10px}
.ann textarea{min-height:120px;resize:vertical}
.annitem{background:var(--panel);border:1px solid var(--edge);border-radius:10px;padding:12px 14px;margin-top:10px}
.annitem h3{font-size:14.5px}.annitem p{white-space:pre-wrap;color:var(--muted);font-size:13.5px;margin:4px 0 8px}
#back{display:none;margin:12px 0 0 14px}
.toast{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);background:var(--panel2);border:1px solid var(--edge);border-radius:9px;padding:9px 14px;font-size:13.5px;display:none;z-index:9}
@media(max-width:780px){
 main{display:block;height:auto}
 #listcol{border-right:0}
 body.show-detail #listcol{display:none}
 body:not(.show-detail) #detailcol{display:none}
 #back{display:inline-block}
 #detail{padding:14px}
}
</style></head><body>
<header><h1>Inbox</h1>
<button class="tab" id="tab-reports" aria-selected="true">Reports</button>
<button class="tab" id="tab-ann" aria-selected="false">Announcements</button>
<button class="ghost" id="refresh" title="Refresh">Refresh</button>
<button class="ghost" id="logout">Sign out</button></header>
<div id="warn"></div>
<div id="view-reports"><main>
 <div class="col" id="listcol">
  <div class="filters" id="filters">
   <button class="chip" data-s="" aria-pressed="true">All</button>
   <button class="chip" data-s="new" aria-pressed="false">New</button>
   <button class="chip" data-s="read" aria-pressed="false">Read</button>
   <button class="chip" data-s="resolved" aria-pressed="false">Resolved</button>
   <select id="cat" aria-label="Category"><option value="">All types</option><option value="bug">Bugs</option><option value="improvement">Improvements</option><option value="engine_feature">Engine ideas</option></select>
   <input id="q" type="search" placeholder="Search text…" aria-label="Search">
  </div>
  <div id="list"></div>
 </div>
 <div class="col" id="detailcol"><button class="ghost" id="back">&larr; All reports</button><div id="detail"><div class="empty">Select a report.</div></div></div>
</main></div>
<div id="view-ann" style="display:none"><div class="ann">
 <h2>Post an announcement</h2>
 <p style="color:var(--muted);font-size:13px;margin-bottom:12px">Shows in the bell on your hub for every visitor.</p>
 <input id="at" placeholder="Title" maxlength="200"><textarea id="am" placeholder="Message" maxlength="5000"></textarea>
 <button class="btn primary" id="apost">Publish</button>
 <h2 style="margin-top:26px">Published</h2><div id="alist"></div>
</div></div>
<div class="toast" id="toast" role="status"></div>
<script nonce="${nonce}">
(function(){
"use strict";
var $=function(id){return document.getElementById(id)};
var state={status:"",category:"",q:"",current:null,counts:{new:0,read:0,resolved:0},items:[]};
var LABEL={bug:"Bug",improvement:"Improvement",engine_feature:"Engine idea"};
function api(method,path,body){
 var o={method:method,headers:{"X-Requested-With":"realot-inbox"}};
 if(body){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(body)}
 return fetch(path,o).then(function(r){
  if(r.status===401||(r.status===200&&r.headers.get("content-type")&&r.headers.get("content-type").indexOf("text/html")===0)){location.reload();throw new Error("auth")}
  return r.json().then(function(d){if(!r.ok)throw new Error(d.error||("Error "+r.status));return d})});
}
function toast(t){var e=$("toast");e.textContent=t;e.style.display="block";clearTimeout(toast.t);toast.t=setTimeout(function(){e.style.display="none"},2600)}
function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function ago(iso){var s=Math.max(0,(Date.now()-Date.parse(iso))/1000);
 if(s<60)return"just now";if(s<3600)return Math.floor(s/60)+" min ago";if(s<86400)return Math.floor(s/3600)+" h ago";
 if(s<604800)return Math.floor(s/86400)+" d ago";return new Date(iso).toLocaleDateString()}
function size(n){return n>1048576?(n/1048576).toFixed(1)+" MB":Math.round(n/1024)+" KB"}

function updateChips(){
 var c=state.counts,t=c.new+c.read+c.resolved;
 var map={"":"All ("+t+")","new":"New ("+c.new+")","read":"Read ("+c.read+")","resolved":"Resolved ("+c.resolved+")"};
 [].forEach.call(document.querySelectorAll(".chip"),function(b){b.textContent=map[b.dataset.s];b.setAttribute("aria-pressed",String(b.dataset.s===state.status))});
 document.title=(c.new?"("+c.new+") ":"")+"Inbox";
}
function loadList(keepDetail){
 var p="?limit=100";
 if(state.status)p+="&status="+state.status;
 if(state.category)p+="&category="+state.category;
 if(state.q)p+="&q="+encodeURIComponent(state.q);
 return api("GET","/admin/api/reports"+p).then(function(d){
  state.items=d.items;state.counts=d.counts;updateChips();
  var list=$("list");list.textContent="";
  if(!d.items.length){list.appendChild(el("div","empty","No reports here."));return}
  d.items.forEach(function(r){
   var b=el("button","item");b.dataset.id=r.id;
   if(state.current===r.id)b.setAttribute("aria-current","true");
   var top=el("div","top");top.appendChild(el("span","dot "+r.status));
   top.appendChild(el("span","tag "+r.category,LABEL[r.category]||r.category));
   if(r.media_kind)top.appendChild(el("span","tag",r.media_kind==="video"?"video":"image"));
   top.appendChild(el("span",null,ago(r.created_at)));
   b.appendChild(top);b.appendChild(el("div","pv",r.preview||"(attachment only)"));
   b.addEventListener("click",function(){openReport(r.id)});
   list.appendChild(b);
  });
 }).catch(function(e){if(e.message!=="auth")toast(e.message)});
}
function parseMessage(text){
 var parts=String(text).split("\\n\\n---\\n"),out={body:parts[0]||"",contact:"",env:""};
 parts.slice(1).forEach(function(p){
  if(p.indexOf("Contact: ")===0)out.contact=p.slice(9);
  else if(p.indexOf("Environment: ")===0)out.env=p.slice(13);
  else out.body+="\\n\\n"+p;
 });
 return out;
}
function setStatus(id,status){return api("POST","/admin/api/reports/"+id,{status:status}).then(function(){return loadList()})}
function openReport(id){
 state.current=id;document.body.classList.add("show-detail");
 api("GET","/admin/api/reports/"+id).then(function(r){
  var d=$("detail");d.textContent="";
  var p=parseMessage(r.message);
  var meta=el("div","meta");
  meta.appendChild(el("span","tag "+r.category,LABEL[r.category]||r.category));
  meta.appendChild(el("span",null,new Date(r.createdAt).toLocaleString()));
  meta.appendChild(el("span",null,"· "+r.status));
  d.appendChild(meta);
  if(p.body)d.appendChild(el("div","msg",p.body));
  if(r.mediaKind){
   var src="/admin/api/reports/"+r.id+"/media";
   if(r.mediaKind==="video"){var v=el("video","media");v.controls=true;v.preload="metadata";v.src=src;d.appendChild(v)}
   else{var a=document.createElement("a");a.href=src;a.target="_blank";a.rel="noopener";var i=el("img","media");i.alt="Attachment";i.src=src;a.appendChild(i);d.appendChild(a)}
   d.appendChild(el("div","box",r.mediaName+" · "+size(r.mediaSize)));
  }
  if(p.contact){var c=el("div","box");c.appendChild(el("b",null,"Contact"));c.appendChild(document.createTextNode(p.contact));d.appendChild(c)}
  if(p.env){var e=el("div","box");e.appendChild(el("b",null,"Environment"));e.appendChild(document.createTextNode(p.env));d.appendChild(e)}
  var act=el("div","actions");
  function btn(text,cls,fn){var b=el("button","btn "+(cls||""),text);b.addEventListener("click",fn);act.appendChild(b)}
  if(r.status!=="resolved")btn("Mark resolved","primary",function(){setStatus(r.id,"resolved").then(function(){openReport(r.id)})});
  if(r.status==="resolved")btn("Reopen",null,function(){setStatus(r.id,"read").then(function(){openReport(r.id)})});
  if(r.status==="new")btn("Mark read",null,function(){setStatus(r.id,"read").then(function(){openReport(r.id)})});
  else if(r.status==="read")btn("Mark unread",null,function(){setStatus(r.id,"new").then(function(){openReport(r.id)})});
  btn("Delete","danger",function(){
   if(!confirm("Delete this report"+(r.mediaKind?" and its attachment":"")+" forever?"))return;
   api("DELETE","/admin/api/reports/"+r.id).then(function(){state.current=null;$("detail").textContent="";$("detail").appendChild(el("div","empty","Deleted."));document.body.classList.remove("show-detail");loadList()});
  });
  d.appendChild(act);
  if(r.status==="new")setStatus(r.id,"read");   // opening a report marks it read
 }).catch(function(e){if(e.message!=="auth")toast(e.message)});
}
function loadAnn(){
 api("GET","/admin/api/announcements").then(function(d){
  var l=$("alist");l.textContent="";
  if(!d.items.length){l.appendChild(el("div","empty","Nothing published yet."));return}
  d.items.forEach(function(a){
   var box=el("div","annitem");box.appendChild(el("h3",null,a.title));box.appendChild(el("p",null,a.message));
   var f=el("div","meta",new Date(a.createdAt).toLocaleString()+" ");
   var del=el("button","ghost","Delete");del.addEventListener("click",function(){
    if(!confirm("Delete this announcement?"))return;
    api("DELETE","/admin/api/announcements/"+a.id).then(loadAnn).catch(function(e){toast(e.message)})});
   f.appendChild(del);box.appendChild(f);l.appendChild(box);
  });
 }).catch(function(e){if(e.message!=="auth")toast(e.message)});
}
function tab(name){
 $("view-reports").style.display=name==="reports"?"":"none";
 $("view-ann").style.display=name==="ann"?"":"none";
 $("tab-reports").setAttribute("aria-selected",String(name==="reports"));
 $("tab-ann").setAttribute("aria-selected",String(name==="ann"));
 if(name==="ann")loadAnn();
}
$("tab-reports").addEventListener("click",function(){tab("reports")});
$("tab-ann").addEventListener("click",function(){tab("ann")});
$("refresh").addEventListener("click",function(){loadList();toast("Refreshed")});
$("back").addEventListener("click",function(){document.body.classList.remove("show-detail")});
$("logout").addEventListener("click",function(){api("POST","/admin/logout",{}).then(function(){location.reload()}).catch(function(){location.reload()})});
$("filters").addEventListener("click",function(e){var b=e.target.closest(".chip");if(!b)return;state.status=b.dataset.s;loadList()});
$("cat").addEventListener("change",function(){state.category=this.value;loadList()});
var qt;$("q").addEventListener("input",function(){var v=this.value;clearTimeout(qt);qt=setTimeout(function(){state.q=v.trim();loadList()},300)});
$("apost").addEventListener("click",function(){
 var t=$("at").value.trim(),m=$("am").value.trim();
 api("POST","/admin/api/announcements",{title:t,message:m}).then(function(){$("at").value="";$("am").value="";toast("Published");loadAnn()}).catch(function(e){toast(e.message)});
});
api("GET","/admin/api/status").then(function(d){
 if(d.warnings&&d.warnings.length){var w=$("warn");w.style.display="block";w.textContent="Setup: "+d.warnings.join("  •  ")}
}).catch(function(){});
loadList();
setInterval(function(){if(!document.hidden)loadList()},30000);
})();
</script></body></html>`;
}

// ------------------------------------------------------------------ router

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;
    const nonce = randomId(12);
    try {
      return withSecurity(await route(request, env, url, path, method, nonce));
    } catch (err) {
      console.error("inbox error:", err && err.message);
      return withSecurity(json({ error: "server_error" }, 500));
    }
  },
};

async function route(request, env, url, path, method, nonce) {
  if (path === "/robots.txt") {
    return new Response("# Private site. Pages carry a noindex header, so search engines may crawl but never list them.\nUser-agent: *\nAllow: /\n", { headers: { "Content-Type": "text/plain" } });
  }
  if (path === "/health" && method === "GET") {
    return json({ ok: true, db: !!env.DB, media: !!env.MEDIA, adminPasswordSet: !!env.ADMIN_PASSWORD });
  }

  // ---- public API (CORS-limited to your hub)
  if (path === "/api/feedback" || path === "/api/developer-messages") {
    const cors = publicCors(request, env);
    if (cors === null) return json({ error: "origin_not_allowed", detail: "Add this site's address to ALLOWED_ORIGINS." }, 403);
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (path === "/api/feedback" && method === "POST") return handleFeedback(request, env, cors);
    if (path === "/api/developer-messages" && method === "GET") return handleAnnouncements(request, env, cors);
    return json({ error: "method_not_allowed" }, 405, cors);
  }

  // ---- everything below is private
  if (path === "/admin/login" && method === "POST") return handleLogin(request, env);
  const signedIn = await isSignedIn(request, env);

  if (path === "/" || path === "/admin") {
    if (method !== "GET") return json({ error: "method_not_allowed" }, 405);
    if (!env.ADMIN_PASSWORD) {
      return html(loginPage(nonce, "Setup needed: the ADMIN_PASSWORD secret has not been added in Cloudflare yet."), 200, nonce);
    }
    return signedIn ? html(dashboardPage(nonce), 200, nonce) : html(loginPage(nonce, ""), 200, nonce);
  }

  if (path === "/admin/logout" && method === "POST") {
    return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
  }
  if (path.startsWith("/admin/api/")) {
    if (!signedIn) return json({ error: "unauthorized" }, 401);
    return adminApi(request, env, path);
  }
  return json({ error: "not_found" }, 404);
}

export { sniff, originAllowed, parseOrigins };
