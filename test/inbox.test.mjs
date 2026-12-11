import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";

function makeD1() {
  const db = new DatabaseSync(":memory:");
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => { db.prepare(sql).run(...args); return { success: true }; },
    _run: () => db.prepare(sql).run(...args),
  });
  return { prepare: (s) => stmt(s), batch: async (list) => { for (const s of list) s._run(); return []; } };
}
function makeKV() {
  const m = new Map();
  return {
    put: async (k, v) => m.set(k, v),
    get: async (k) => m.get(k) ?? null,
    delete: async (k) => m.delete(k),
    _m: m,
  };
}
const PW = "correct horse battery staple";
const HUB = "https://realot.studio";
const newEnv = () => ({ DB: makeD1(), MEDIA: makeKV(), ADMIN_PASSWORD: PW, ALLOWED_ORIGINS: HUB + ",https://*.pages.dev" });
const call = (env, path, init = {}) => worker.fetch(new Request("https://inbox.test" + path, init), env);
const AJ = { "X-Requested-With": "realot-inbox", "Content-Type": "application/json" };

async function login(env) {
  const r = await call(env, "/admin/login", { method: "POST", headers: AJ, body: JSON.stringify({ password: PW }) });
  assert.equal(r.status, 200);
  return r.headers.get("Set-Cookie").split(";")[0];
}
const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8]);
function report(fields = {}, file) {
  const f = new FormData();
  f.set("category", "bug"); f.set("message", "The editor crashes on save");
  for (const [k, v] of Object.entries(fields)) f.set(k, v);
  if (file) f.set("media", file, file.name);
  return { method: "POST", headers: { Origin: HUB, "CF-Connecting-IP": fields.ip || "1.1.1.1" }, body: f };
}

test("no password: login page only, noindex everywhere", async () => {
  const env = newEnv();
  for (const p of ["/", "/admin", "/health", "/robots.txt", "/nope", "/admin/api/reports"]) {
    const r = await call(env, p);
    assert.match(r.headers.get("X-Robots-Tag"), /noindex/, p);
  }
  const r = await call(env, "/");
  const t = await r.text();
  assert.match(t, /Private area/);
  assert.doesNotMatch(t, /Announcements/);
  assert.match(t, /name="robots" content="noindex/);
  assert.equal((await call(env, "/admin/api/reports")).status, 401);
});

test("login: wrong password, lockout, correct password, dashboard", async () => {
  const env = newEnv();
  const bad = () => call(env, "/admin/login", { method: "POST", headers: { ...AJ, "CF-Connecting-IP": "9.9.9.9" }, body: JSON.stringify({ password: "nope" }) });
  for (let i = 0; i < 5; i++) assert.equal((await bad()).status, 401);
  assert.equal((await bad()).status, 429);
  // right password from the locked IP is also refused
  const locked = await call(env, "/admin/login", { method: "POST", headers: { ...AJ, "CF-Connecting-IP": "9.9.9.9" }, body: JSON.stringify({ password: PW }) });
  assert.equal(locked.status, 429);
  const cookie = await login(env);
  const dash = await call(env, "/", { headers: { Cookie: cookie } });
  assert.match(await dash.text(), /Announcements/);
  assert.match((await call(env, "/", { headers: { Cookie: cookie } })).headers.get("Content-Security-Policy"), /nonce-/);
});

test("login needs CSRF header; tampered/other-password cookies rejected", async () => {
  const env = newEnv();
  assert.equal((await call(env, "/admin/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: PW }) })).status, 403);
  const cookie = await login(env);
  const [name, val] = cookie.split("=");
  const tampered = name + "=" + val.slice(0, -2) + "xx";
  assert.equal((await call(env, "/admin/api/reports", { headers: { Cookie: tampered } })).status, 401);
  const expired = name + "=1.abc." + val.split(".")[2];
  assert.equal((await call(env, "/admin/api/reports", { headers: { Cookie: expired } })).status, 401);
  assert.equal((await call(env, "/admin/api/reports", { headers: { Cookie: cookie } })).status, 200);
  const env2 = { ...env, ADMIN_PASSWORD: "a totally different password" };
  assert.equal((await call(env2, "/admin/api/reports", { headers: { Cookie: cookie } })).status, 401);
});

test("admin writes need CSRF header", async () => {
  const env = newEnv();
  const cookie = await login(env);
  const r = await call(env, "/admin/api/announcements", { method: "POST", headers: { Cookie: cookie, "Content-Type": "application/json" }, body: JSON.stringify({ title: "a", message: "b" }) });
  assert.equal(r.status, 403);
});

test("public report: valid, then shows in inbox; status, delete", async () => {
  const env = newEnv();
  const r = await call(env, "/api/feedback", report());
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), HUB);
  const { id } = await r.json();
  const cookie = await login(env);
  const list = await (await call(env, "/admin/api/reports", { headers: { Cookie: cookie } })).json();
  assert.equal(list.items.length, 1);
  assert.equal(list.counts.new, 1);
  const one = await (await call(env, "/admin/api/reports/" + id, { headers: { Cookie: cookie } })).json();
  assert.equal(one.message, "The editor crashes on save");
  const up = await call(env, "/admin/api/reports/" + id, { method: "POST", headers: { ...AJ, Cookie: cookie }, body: JSON.stringify({ status: "resolved" }) });
  assert.equal(up.status, 200);
  const bad = await call(env, "/admin/api/reports/" + id, { method: "POST", headers: { ...AJ, Cookie: cookie }, body: JSON.stringify({ status: "x" }) });
  assert.equal(bad.status, 400);
  const filtered = await (await call(env, "/admin/api/reports?status=resolved&q=crash", { headers: { Cookie: cookie } })).json();
  assert.equal(filtered.items.length, 1);
  const purge = await (await call(env, "/admin/api/purge", { method: "POST", headers: { ...AJ, Cookie: cookie }, body: JSON.stringify({ status: "resolved" }) })).json();
  assert.equal(purge.deleted, 1);
  assert.equal((await call(env, "/admin/api/reports/" + id, { headers: { Cookie: cookie } })).status, 404);
});

test("public report rejections", async () => {
  const env = newEnv();
  assert.equal((await call(env, "/api/feedback", report({ category: "weird" }))).status, 400);
  assert.equal((await call(env, "/api/feedback", report({ message: "x" }))).status, 400);
  const trap = await call(env, "/api/feedback", report({ website: "http://spam" }));
  assert.equal(trap.status, 200);
  assert.equal((await (await call(env, "/admin/api/reports", { headers: { Cookie: await login(env) } })).json()).items.length, 0);
  const evil = await call(env, "/api/feedback", { ...report(), headers: { Origin: "https://evil.example" } });
  assert.equal(evil.status, 403);
  const pages = await call(env, "/api/feedback", { ...report(), headers: { Origin: "https://x.pages.dev" } });
  assert.equal(pages.status, 200);
  const exe = new File([new Uint8Array([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0])], "a.png", { type: "image/png" });
  assert.equal((await call(env, "/api/feedback", report({}, exe))).status, 415);
  const pre = await call(env, "/api/feedback", { method: "OPTIONS", headers: { Origin: HUB } });
  assert.equal(pre.status, 204);
});

test("rate limit: 5 per window per IP", async () => {
  const env = newEnv();
  for (let i = 0; i < 5; i++) assert.equal((await call(env, "/api/feedback", report())).status, 200);
  const r = await call(env, "/api/feedback", report());
  assert.equal(r.status, 429);
  assert.equal((await r.json()).error, "slow_down");
  assert.equal((await call(env, "/api/feedback", report({ ip: "2.2.2.2" }))).status, 200);
});

test("attachment: stored, only admin can fetch, range works, delete removes", async () => {
  const env = newEnv();
  const file = new File([PNG], "shot.png", { type: "application/octet-stream" });
  const { id } = await (await call(env, "/api/feedback", report({ message: "" }, file))).json();
  assert.equal(env.MEDIA._m.size, 1);
  assert.equal((await call(env, `/admin/api/reports/${id}/media`)).status, 401);
  const cookie = await login(env);
  const m = await call(env, `/admin/api/reports/${id}/media`, { headers: { Cookie: cookie } });
  assert.equal(m.status, 200);
  assert.equal(m.headers.get("Content-Type"), "image/png");
  assert.match(m.headers.get("Content-Security-Policy"), /sandbox/);
  assert.equal((await m.arrayBuffer()).byteLength, PNG.length);
  const part = await call(env, `/admin/api/reports/${id}/media`, { headers: { Cookie: cookie, Range: "bytes=2-5" } });
  assert.equal(part.status, 206);
  assert.equal(part.headers.get("Content-Range"), `bytes 2-5/${PNG.length}`);
  assert.equal((await part.arrayBuffer()).byteLength, 4);
  await call(env, "/admin/api/reports/" + id, { method: "DELETE", headers: { ...AJ, Cookie: cookie } });
  assert.equal(env.MEDIA._m.size, 0);
});

test("announcements: create, public list, delete", async () => {
  const env = newEnv();
  const cookie = await login(env);
  assert.equal((await call(env, "/admin/api/announcements", { method: "POST", headers: { ...AJ, Cookie: cookie }, body: JSON.stringify({ title: "", message: "x" }) })).status, 400);
  const c = await call(env, "/admin/api/announcements", { method: "POST", headers: { ...AJ, Cookie: cookie }, body: JSON.stringify({ title: "Hello", message: "World <b>" }) });
  const { id } = await c.json();
  const pub = await call(env, "/api/developer-messages?after=2000-01-01T00:00:00Z", { headers: { Origin: HUB } });
  const items = await pub.json();
  assert.equal(items.length, 1);
  assert.deepEqual(Object.keys(items[0]).sort(), ["createdAt", "id", "message", "title"]);
  const none = await (await call(env, "/api/developer-messages?after=2999-01-01T00:00:00Z", { headers: { Origin: HUB } })).json();
  assert.equal(none.length, 0);
  await call(env, "/admin/api/announcements/" + id, { method: "DELETE", headers: { ...AJ, Cookie: cookie } });
  assert.equal((await (await call(env, "/api/developer-messages")).json()).length, 0);
});

test("missing ADMIN_PASSWORD: nobody can sign in", async () => {
  const env = { ...newEnv(), ADMIN_PASSWORD: undefined };
  const r = await call(env, "/admin/login", { method: "POST", headers: AJ, body: JSON.stringify({ password: "" }) });
  assert.equal(r.status, 503);
  assert.equal((await call(env, "/admin/api/reports")).status, 401);
});
