// Live conformance: JS SDK (Node) vs canonical GharBase server.
// Env: GB_BASE, GB_SETUP_TOKEN, GB_EMAIL, GB_PASSWORD (fake data only).
import { createHmac } from "node:crypto";
import {
  GharBaseClient, AuthError, ConflictError, MfaRequiredError,
  NotFoundError, ValidationError,
} from "../js/src/index.js";

const { GB_BASE: BASE, GB_SETUP_TOKEN: TOKEN,
        GB_EMAIL: EMAIL, GB_PASSWORD: PASSWORD } = process.env;
let passed = 0, failed = 0;
function check(label, cond, extra = "") {
  if (cond) { passed++; console.log(`PASS ${label}`); }
  else { failed++; console.log(`FAIL ${label} ${extra}`); }
}
async function expect(label, Cls, fn, { status, code } = {}) {
  try { await fn(); check(label, false, "no exception"); return null; }
  catch (e) {
    const ok = e instanceof Cls
      && (status === undefined || e.status === status)
      && (code === undefined || e.code === code);
    check(label, ok, `got ${e.name} status=${e.status} code=${e.code} msg=${e.message}`);
    return e;
  }
}

const gb = new GharBaseClient({ baseUrl: BASE });

// -- health / setup ------------------------------------------------------
const h = await gb.health();
check("health bare liveness", h.status === "ok" && h.service === "gharbase" && !("needs_setup" in h), JSON.stringify(h));
check("setupStatus needs_setup", (await gb.setupStatus()).needs_setup === true);
await expect("setup wrong token rejected", Error,
  () => gb.setup(EMAIL, PASSWORD, "galat-token"));
const user = await gb.setup(EMAIL, PASSWORD, TOKEN);
check("setup returns admin user", user.email === EMAIL && user.role === "admin", JSON.stringify(user));
check("setupStatus now false", (await gb.setupStatus()).needs_setup === false);
await expect("setup again -> 409 conflict", ConflictError,
  () => new GharBaseClient({ baseUrl: BASE }).setup(EMAIL, PASSWORD, TOKEN),
  { status: 409 });
check("me after setup (cookie jar)", (await gb.me()).email === EMAIL);

// -- logout / login / error Hindi ----------------------------------------
await gb.logout();
const e1 = await expect("me after logout -> AuthError 401", AuthError,
  () => gb.me(), { status: 401, code: "unauthenticated" });
check("401 trilingual: hi Devanagari + hinglish + en (Task 38)",
  !!e1?.messageHi && !!e1?.messageHinglish && !!e1?.messageEn
  && /[\u0900-\u097f]/.test(e1.messageHi), e1?.messageHi);
check("401 message is Hindi-first (messageHi)",
  e1?.message === e1?.messageHi, e1?.message);
const e2 = await expect("login wrong password -> AuthError", AuthError,
  () => gb.login(EMAIL, "galat-rahasy-12345"),
  { status: 401, code: "invalid_credentials" });
check("wrong-pw hinglish Hindi", (e2?.messageHinglish ?? "").includes("galat"), e2?.messageHinglish);
const loginData = await gb.login(EMAIL, PASSWORD);
check("login ok", loginData.user.role === "admin" && !!gb.token);

// -- table admin + CRUD ----------------------------------------------------
const desc = await gb.createTable("grahak", [
  { name: "name", type: "text", required: true },
  { name: "balance", type: "int" },
  { name: "phone", type: "text", unique: true },
]);
check("createTable desc", desc.name === "grahak" && desc.columns.length === 3, JSON.stringify(desc));
check("listTables contains grahak", (await gb.listTables()).includes("grahak"));
check("describeTable", (await gb.describeTable("grahak")).read_rule === "admin");

const t = gb.table("grahak");
const r1 = await t.create({ name: "राम कुमार", balance: 500, phone: "9000000001" });
const r2 = await t.create({ name: "Shyam", balance: 150 });
const r3 = await t.create({ name: "Meena", balance: 900, phone: "9000000002" });
check("create returns row with id", [r1, r2, r3].every((r) => r.id), JSON.stringify(r1));
check("get row", (await t.get(r1.id)).name === "राम कुमार");
check("update row", (await t.update(r2.id, { balance: 200 })).balance === 200);

const page = await t.list({ limit: 2, offset: 0 });
check("pagination page1", page.rows.length === 2 && page.total === 3, JSON.stringify(page));
const page2 = await t.list({ limit: 2, offset: 2 });
check("pagination page2", page2.rows.length === 1 && page2.total === 3);
let iterCount = 0;
for await (const _row of t.listAll({ pageSize: 2 })) iterCount++;
check("listAll all", iterCount === 3);
const srt = await t.list({ sort: "-balance" });
check("sort -balance",
  JSON.stringify(srt.rows.map((r) => r.balance)) === "[900,500,200]");
check("filter gte", (await t.list({ filters: [["balance", "gte", 500]] })).total === 2);
const fc = await t.list({ filters: [["name", "contains", "राम"]] });
check("filter contains Hindi", fc.total === 1 && fc.rows[0].id === r1.id);
check("filter in list",
  (await t.list({ filters: [["id", "in", [r1.id, r3.id]]] })).total === 2);
const fn = await t.list({ filters: [["phone", "is_null", true]] });
check("filter is_null", fn.total === 1 && fn.rows[0].id === r2.id);
check("filter eq string typed",
  (await t.list({ filters: { name: "Shyam" } })).total === 1);

await expect("get missing row -> NotFound 404", NotFoundError,
  () => t.get(99999), { status: 404, code: "not_found" });
await expect("create missing required -> Validation 400", ValidationError,
  () => t.create({ balance: 1 }), { status: 400 });
await expect("create unknown column -> Validation 400", ValidationError,
  () => t.create({ name: "X", ajnabee: 1 }), { status: 400 });
await expect("create dup unique -> Conflict 409", ConflictError,
  () => t.create({ name: "Dup", phone: "9000000001" }), { status: 409 });

// -- SSE -------------------------------------------------------------------
const events = [];
let resolveEvents;
const got3 = new Promise((r) => { resolveEvents = r; });
const sub = gb.subscribe("grahak", (ev) => {
  events.push(ev);
  if (events.length >= 3) resolveEvents();
}, { reconnect: false });
await new Promise((r) => setTimeout(r, 700));
const r4 = await t.create({ name: "SSE Wala", balance: 1 });
await t.update(r4.id, { balance: 2 });
await t.delete(r4.id);
await Promise.race([got3, new Promise((r) => setTimeout(r, 10000))]);
sub.close();
check("SSE row.created/updated/deleted",
  JSON.stringify(events.map((e) => e.event))
    === JSON.stringify(["row.created", "row.updated", "row.deleted"]),
  JSON.stringify(events.map((e) => e.event)));
check("SSE data shape {table,row}",
  events[0]?.data?.table === "grahak" && events[0]?.data?.row?.name === "SSE Wala",
  JSON.stringify(events[0]?.data));
await expect("subscribe missing table -> NotFound", NotFoundError, async () => {
  const s2 = gb.subscribe("nahi_hai", () => {}, { reconnect: false });
  await s2.done;
}, { status: 404 });

// -- files -----------------------------------------------------------------
const rec = await gb.files.upload(
  new TextEncoder().encode("Namaste dukaan\n"), { filename: "note.txt" });
check("upload returns file record",
  !!rec.id && rec.original_name === "note.txt" && rec.size === 15,
  JSON.stringify(rec));
await expect("upload bad extension client-side", ValidationError,
  () => gb.files.upload(new Uint8Array([77, 90]), { filename: "evil.exe" }));
await expect("upload magic mismatch -> server Validation 400", ValidationError,
  () => gb.files.upload(new TextEncoder().encode("ye png nahi hai"),
                        { filename: "photo.png" }),
  { status: 400 });
const listing = await gb.files.list();
check("list files contains upload",
  listing.files.some((f) => f.id === rec.id), JSON.stringify(listing));
check("list files total null (server gap)", listing.total === null);
const dl = await gb.files.download(rec.id);
check("download bytes equal",
  new TextDecoder().decode(await dl.blob.arrayBuffer()) === "Namaste dukaan\n");
await expect("download missing -> NotFound", NotFoundError,
  () => gb.files.download("nahi-hai"), { status: 404 });
check("delete file", (await gb.files.delete(rec.id)).deleted === true);
await expect("download after delete -> NotFound", NotFoundError,
  () => gb.files.download(rec.id), { status: 404 });

// -- session resume + delete row -------------------------------------------
const token = gb.token;
check("token exposed", !!token);
const gb2 = new GharBaseClient({ baseUrl: BASE, token });
check("resumed me", (await gb2.me()).email === EMAIL);
const gb3 = new GharBaseClient({ baseUrl: BASE, token });
check("resumed mutation (lazy CSRF)",
  (await gb3.table("grahak").update(r2.id, { balance: 250 })).balance === 250);
check("delete row", (await t.delete(r3.id)).deleted === true);
await expect("get deleted row -> NotFound", NotFoundError,
  () => t.get(r3.id), { status: 404 });

// -- API key auth (Task 33 server + Task 41 SDK Bearer fix) ----------------
// Table permission rules still apply under a key's scope ceiling, and a
// fresh table is private: open it to members first (admin session).
await gb.setTablePermissions("grahak",
  { readRule: "member", writeRule: "member", ownerOnly: false,
    adminPassword: PASSWORD }); // Audit8 M1 widening
const keyData = await gb._request("POST", "/api/v1/api-keys",
  { body: { name: "conf-writer", scopes: ["write:grahak"] } });
check("api key created (raw shown once)", !!keyData.raw_key);
const keyGb = new GharBaseClient({ baseUrl: BASE, apiKey: keyData.raw_key });
check("api key list rows (write implies read)",
  (await keyGb.table("grahak").list()).total >= 1);
const krow = await keyGb.table("grahak").create({ name: "Key Wala", balance: 7 });
check("api key insert row", krow.name === "Key Wala", JSON.stringify(krow));
check("api key client health (key not sent off table routes)",
  (await keyGb.health()).status === "ok");
const roData = await gb._request("POST", "/api/v1/api-keys",
  { body: { name: "conf-reader", scopes: ["read:grahak"] } });
const roGb = new GharBaseClient({ baseUrl: BASE, apiKey: roData.raw_key });
await expect("read-only key insert -> scope_denied 403", Error,
  () => roGb.table("grahak").create({ name: "Nahi" }),
  { status: 403, code: "scope_denied" });
const wrongKey = "gb_live_" + "0".repeat(16) + ".wrong";
const badGb = new GharBaseClient(
  { baseUrl: BASE, apiKey: wrongKey });
await expect("wrong key -> invalid_api_key 401", Error,
  () => badGb.table("grahak").list(),
  { status: 401, code: "invalid_api_key" });


// -- Task 132: reference options / searchHi / CSV / webhooks --------------
await gb.createTable("udhaar", [
  { name: "grahak_id", type: "reference", references: "grahak", required: true },
  { name: "rakam", type: "int", required: true },
]);
const u1 = await gb.table("udhaar").create({ grahak_id: r1.id, rakam: 300 });
check("reference insert", u1.grahak_id === r1.id, JSON.stringify(u1));
const opts = await gb.table("udhaar")
  .referenceOptions("grahak_id", { query: "राम", selected: r1.id });
check("referenceOptions label+selected pin",
  opts.options?.[0]?.id === r1.id && opts.options[0].label.includes("राम"),
  JSON.stringify(opts));
await expect("referenceOptions bad column -> NotFound", Error,
  () => gb.referenceOptions("udhaar", "rakam"), { status: 404 });

const pustak = await gb.table("grahak").create({ name: "पुस्तक भंडार", balance: 10 });
const hi = await gb.searchHi("grahak", "name", "kitab");
check("searchHi kitab finds pustak",
  hi.rows.some((r) => r.id === pustak.id), JSON.stringify(hi));
const exact = await gb.table("grahak")
  .list({ filters: [["name", "search", "kitab"]] });
check("exact search kitab does not fold",
  exact.rows.every((r) => r.id !== pustak.id), JSON.stringify(exact));

const csvBytes = new TextEncoder().encode("name,balance\nCSV Wala,10\nGalat,abc\n");
const plan = await gb.importCsvFile("grahak", csvBytes, { previewOnly: true });
check("csv preview dry-run counts",
  plan.valid_count === 1 && plan.error_count === 1, JSON.stringify(plan));
check("csv preview wrote nothing",
  (await gb.table("grahak").list({ filters: { name: "CSV Wala" } })).total === 0);
const done = await gb.importCsv("grahak", plan.file_id, { mode: "skip_errors" });
check("csv import skip_errors", done.imported === 1, JSON.stringify(done));
const out = await gb.exportCsv("grahak");
check("csv export body+headers",
  out.text.includes("CSV Wala") && out.truncated === false
    && out.exportedRows === out.totalRows && out.filename === "grahak.csv",
  out.filename);

// Webhook admin: disable at once; no row writes while enabled, so
// no delivery is ever attempted to the example URL.
const wh = await gb.createWebhook("conf-hook", "https://example.com/hook",
  { events: ["row.created"], tables: ["grahak"], fields: ["name"],
    adminPassword: PASSWORD });
const whId = wh.webhook.id;
check("webhook create secret once", !!wh.signing_secret);
check("webhook list+counts",
  (await gb.listWebhooks()).webhooks.some((w) => w.id === whId));
check("webhook disable",
  (await gb.updateWebhook(whId, { enabled: false })).enabled === false);
check("webhook get deliveries list",
  Array.isArray((await gb.getWebhook(whId)).deliveries));
const rot = await gb.rotateWebhookSecret(whId, { adminPassword: PASSWORD });
check("webhook rotate secret changes",
  !!rot.signing_secret && rot.signing_secret !== wh.signing_secret);
check("webhook delete",
  (await gb.deleteWebhook(whId, { adminPassword: PASSWORD })).deleted === true);
await expect("webhook private url refused", Error,
  () => gb.createWebhook("bura", "https://127.0.0.1/hook",
    { adminPassword: PASSWORD }));

// -- MFA second step (Task 92 server + Task 102 SDK) ----------------------
// Enrol via raw routes (SDK deliberately has no enrol helper: secret
// handling stays in dashboard/API docs), then prove SDK login flows.
function totpCode(secretB32, offsetPeriods = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const bytes = [];
  for (const ch of secretB32.replace(/=+$/, "")) {
    value = (value << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000) + offsetPeriods;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(msg).digest();
  const start = digest[digest.length - 1] & 0x0f;
  const code = (digest.readUInt32BE(start) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

const enrol = await gb._request("POST", "/api/v1/auth/mfa/enrol",
  { body: { password: PASSWORD } });
const secret = enrol.secret;
const confirmed = await gb._request("POST", "/api/v1/auth/mfa/confirm",
  { body: { code: totpCode(secret), password: PASSWORD } });
const recovery = confirmed.recovery_codes;
check("mfa enrol+confirm, recovery codes shown once",
  confirmed.enabled === true && recovery.length === 10);
await gb.logout();

// Password only: typed challenge, NO session (me -> 401).
const eMfa = await expect("mfa login password-only -> MfaRequiredError",
  MfaRequiredError, () => gb.login(EMAIL, PASSWORD),
  { status: 200, code: "mfa_required" });
check("mfa challenge carried, hindi message, no session token",
  !!eMfa?.challengeToken && !!eMfa?.expiresAt
    && (eMfa?.messageHi ?? "").includes("authenticator")
    && gb.token === null && gb.user === null);
await expect("me during pending mfa -> AuthError 401", AuthError,
  () => gb.me(), { status: 401, code: "unauthenticated" });
// Confirm used the current counter (replay-protected) and Audit7
// L5 refuses future-window codes, so wait for the next period and
// use its code in its own window (never a future code).
const curCode = totpCode(secret);
const wrongCode = (curCode[0] === "0" ? "1" : "0") + curCode.slice(1);
await expect("mfa wrong code -> AuthError mfa_invalid", AuthError,
  () => gb.completeMfaLogin(eMfa.challengeToken, wrongCode),
  { status: 401, code: "mfa_invalid" });
check("still no session after wrong code", gb.token === null);
await new Promise((r) => setTimeout(r, 30000 - (Date.now() % 30000) + 300));
const mfaData = await gb.completeMfaLogin(eMfa.challengeToken, totpCode(secret));
check("mfa complete -> user + session",
  mfaData.user.email === EMAIL && !!gb.token);
check("me after mfa", (await gb.me()).email === EMAIL);
await gb.logout();

// One-call with recovery code, then provider with another recovery
// code (TOTP counter cannot replay inside the same window).
const oneCall = await gb.login(EMAIL, PASSWORD, { mfaCode: recovery[0] });
check("mfa login({mfaCode: recovery}) one call",
  oneCall.user.email === EMAIL && !!gb.token);
await gb.logout();
let seenChallenge = null;
const viaProvider = await gb.login(EMAIL, PASSWORD, {
  mfaCodeProvider: async (challenge) => {
    seenChallenge = challenge;
    return recovery[1];
  },
});
check("mfa login({mfaCodeProvider}) one call",
  viaProvider.user.email === EMAIL
    && !!seenChallenge?.challengeToken && !!gb.token);
await gb.logout();
await expect("me after final logout -> AuthError", AuthError,
  () => gb.me(), { status: 401 });

console.log(`SUMMARY js passed=${passed} failed=${failed}`);
process.exit(failed ? 1 : 0);
