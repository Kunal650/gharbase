// GharBase JS SDK tests — node:test + mock fetch, no live server, no deps.
// Updated to the real server contract in Wave 5 Task 35 (cookie+CSRF,
// raw upload, /events, JSON filter values). Live conformance:
// ../../conformance/ . Boss re-run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";

import GharBaseClient, {
  SSEParser, parseSSE, encodeFilters,
  GharBaseError, ValidationError, AuthError, MfaRequiredError, PermissionError,
  NotFoundError, ConflictError, RateLimitError, ServerError,
  NetworkError, TimeoutError, ProtocolError,
} from "../src/index.js";

const BASE = "http://127.0.0.1:8765";

function jsonResponse(status, payload, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}
const ok = (data, status = 200, headers) =>
  jsonResponse(status, { ok: true, data }, headers);
const err = (status, error, headers) =>
  jsonResponse(status, { ok: false, error }, headers);

/** Mock fetch: records calls, replies via handler(call) or a queue. */
function mockFetch(handler) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    const call = { url: String(url), init, method: init.method ?? "GET",
      headers: init.headers ?? {}, body: init.body };
    calls.push(call);
    return handler(call, calls.length);
  };
  return { fetch, calls };
}
const clientWith = (handler, opts = {}) => {
  const { fetch, calls } = mockFetch(handler);
  return { client: new GharBaseClient({ baseUrl: BASE, fetch, ...opts }), calls };
};

// --------------------------------------------------------------- auth

test("login: POST shape, cookie credentials, token captured, user stored", async () => {
  const { client, calls } = clientWith(() =>
    ok({ user: { id: "u1", email: "ram@example.in" }, session_token: "tok-123" }));
  const data = await client.login("ram@example.in", "lamba-password");
  assert.equal(calls[0].url, `${BASE}/api/v1/auth/login`);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].init.credentials, "include"); // browser cookie mode
  assert.equal(calls[0].headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(calls[0].body),
    { email: "ram@example.in", password: "lamba-password" });
  assert.equal(data.user.id, "u1");
  assert.equal(client.user.email, "ram@example.in");
  assert.equal(client.token, "tok-123");
});

test("login cookie + csrf captured; sent on later requests (Node jar)", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-9" }, 200,
           { "set-cookie": "gb_session=tok-9; HttpOnly; Path=/" })
      : ok({ user: { id: "u1" }, csrf_token: "csrf-9" }));
  await client.login("a@example.com", "password-1234");
  await client.me();
  assert.equal(calls[1].url, `${BASE}/api/v1/auth/me`);
  assert.equal(calls[1].headers.Cookie, "gb_session=tok-9");
  assert.equal(calls[1].headers["X-CSRF-Token"], "csrf-9");
  assert.equal(client.token, "tok-9");
});

test("apiKey sends Bearer on table routes only; token resumes session", async () => {
  const a = clientWith(() => ok({ rows: [], total: 0 }), { apiKey: "key-1" });
  await a.client.table("grahak").list();
  assert.equal(a.calls[0].headers.Authorization, "Bearer key-1");
  assert.equal(a.calls[0].headers["X-API-Key"], undefined);
  // Non-table routes must not carry the key (server: 403 there).
  const a2 = clientWith(() => ok({ user: null }), { apiKey: "key-1" });
  await a2.client.me();
  assert.equal(a2.calls[0].headers.Authorization, undefined);

  const b = clientWith(() => ok({ user: null }),
    { apiKey: "key-1", token: "tok-2" });
  await b.client.me();
  assert.equal(b.calls[0].headers.Cookie, "gb_session=tok-2");
  assert.equal(b.calls[0].headers.Authorization, undefined);
});

test("no auth configured: no Authorization header, credentials omit honoured", async () => {
  const { client, calls } = clientWith(() => ok({ rows: [], total: 0 }),
    { credentials: "omit" });
  await client.table("grahak").list();
  assert.ok(calls.every((c) => c.headers.Authorization === undefined));
  assert.equal(calls[0].init.credentials, "omit");
});

test("logout clears token+user even when server call fails", async () => {
  const { client } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      ? ok({ user: { id: "u1" }, token: "tok-1" })
      : err(500, { code: "internal", message_hi: "Server में गड़बड़ हुई।" }));
  await client.login("a@example.com", "password-1234");
  await assert.rejects(client.logout(), ServerError);
  assert.equal(client.token, null);
  assert.equal(client.user, null);
});

test("me() unwraps {user} and stores it", async () => {
  const { client } = clientWith(() => ok({ user: { id: "u7", role: "member" } }));
  const user = await client.me();
  assert.equal(user.id, "u7");
  assert.equal(client.user.role, "member");
});

test("login with empty email/password fails client-side, no request", async () => {
  const { client, calls } = clientWith(() => ok({}));
  await assert.rejects(client.login("", "x"), ValidationError);
  await assert.rejects(client.login("a@example.com", ""), ValidationError);
  assert.equal(calls.length, 0);
});

// --------------------------------------------------------------- MFA (Task 92/102)

const MFA_CHALLENGE = {
  mfa_required: true, challenge_token: "challenge-xyz",
  expires_at: 1893456000,
  message_hi: "Password सही है। अब authenticator app का 6-अंक वाला code डालो।",
  message_hinglish: "Password sahi hai. Ab authenticator app ka 6-ank wala code dalo.",
};
function mfaHandler(call) {
  if (call.url.endsWith("/auth/login")) return ok(MFA_CHALLENGE);
  if (call.url.endsWith("/auth/login/mfa")) {
    const body = JSON.parse(call.body);
    if (body.challenge_token === "challenge-xyz"
        && ["123456", "ABCD-EFGH-JKMN"].includes(body.code)) {
      return ok({ user: { id: "u2", email: "mfa@example.in" },
                  csrf_token: "csrf-mfa" }, 200,
        { "set-cookie": "gb_session=tok-mfa; HttpOnly; Path=/" });
    }
    return err(401, { code: "mfa_invalid",
      message_hi: "Code सही नहीं है।", message_hinglish: "Code sahi nahi hai.",
      message_en: "Invalid MFA code." });
  }
  if (call.url.endsWith("/auth/me")) {
    return (call.headers.Cookie ?? "").includes("gb_session=tok-mfa")
      ? ok({ user: { id: "u2" }, csrf_token: "csrf-mfa" })
      : err(401, { code: "unauthenticated", message_hi: "पहले login करो।" });
  }
  return ok({});
}

test("MFA login throws MfaRequiredError, no session, stale auth cleared", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      && JSON.parse(call.body).email === "ram@example.in"
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" }, 200,
           { "set-cookie": "gb_session=tok-1; HttpOnly; Path=/" })
      : mfaHandler(call));
  await client.login("ram@example.in", "lamba-password");
  assert.equal(client.token, "tok-1");
  await assert.rejects(client.login("mfa@example.in", "lamba-password"),
    (e) => e instanceof MfaRequiredError && e instanceof AuthError
      && e.code === "mfa_required" && e.status === 200
      && e.challengeToken === "challenge-xyz"
      && e.expiresAt === 1893456000
      && e.message === e.messageHi);
  assert.equal(client.token, null);   // stale session not posing as login
  assert.equal(client.user, null);
  await assert.rejects(client.me(), AuthError); // nothing minted
  assert.equal(calls.at(-1).headers.Cookie, undefined);
});

test("completeMfaLogin: shape, cookie+csrf captured, me works", async () => {
  const { client, calls } = clientWith(mfaHandler);
  const data = await client.completeMfaLogin("challenge-xyz", "123456");
  assert.equal(calls[0].url, `${BASE}/api/v1/auth/login/mfa`);
  assert.deepEqual(JSON.parse(calls[0].body),
    { challenge_token: "challenge-xyz", code: "123456" });
  assert.equal(calls[0].headers["X-CSRF-Token"], undefined); // pre-session
  assert.equal(data.user.id, "u2");
  assert.equal(client.token, "tok-mfa");
  assert.equal((await client.me()).id, "u2");
  assert.equal(calls[1].headers.Cookie, "gb_session=tok-mfa");
});

test("MFA wrong code -> AuthError mfa_invalid, still no session", async () => {
  const { client } = clientWith(mfaHandler);
  await assert.rejects(client.completeMfaLogin("challenge-xyz", "000000"),
    (e) => e instanceof AuthError && !(e instanceof MfaRequiredError)
      && e.status === 401 && e.code === "mfa_invalid");
  assert.equal(client.token, null);
  assert.equal(client.user, null);
});

test("login with mfaCode completes in one call (recovery code too)", async () => {
  const { client, calls } = clientWith(mfaHandler);
  const data = await client.login("mfa@example.in", "lamba-password",
    { mfaCode: "ABCD-EFGH-JKMN" });
  assert.equal(data.user.id, "u2");
  assert.deepEqual(calls.map((c) => new URL(c.url).pathname),
    ["/api/v1/auth/login", "/api/v1/auth/login/mfa"]);
  assert.equal(client.token, "tok-mfa");
});

test("login with async mfaCodeProvider receives challenge", async () => {
  const { client } = clientWith(mfaHandler);
  let seen = null;
  const data = await client.auth.login("mfa@example.in", "lamba-password", {
    mfaCodeProvider: async (challenge) => { seen = challenge; return 123456; },
  });
  assert.equal(data.user.id, "u2");
  assert.equal(seen.challengeToken, "challenge-xyz");
  assert.equal(seen.expiresAt, 1893456000);
});

test("provider returning null re-throws same challenge; manual finish works", async () => {
  const { client } = clientWith(mfaHandler);
  await assert.rejects(
    client.login("mfa@example.in", "lamba-password",
      { mfaCodeProvider: () => null }),
    (e) => e instanceof MfaRequiredError
      && e.challengeToken === "challenge-xyz");
  assert.equal(client.token, null);
  const data = await client.auth.loginMfa("challenge-xyz", "123456");
  assert.equal(data.user.id, "u2");
});

test("mfaCode unused when account has no MFA; validation sends nothing", async () => {
  const { client, calls } = clientWith(() =>
    ok({ user: { id: "u1" }, csrf_token: "csrf-1" }));
  const data = await client.login("ram@example.in", "lamba-password",
    { mfaCode: "123456" });
  assert.equal(data.user.id, "u1");
  assert.equal(calls.length, 1);
  const before = calls.length;
  await assert.rejects(client.completeMfaLogin("", "123456"), ValidationError);
  await assert.rejects(client.completeMfaLogin("challenge-xyz", ""), ValidationError);
  await assert.rejects(client.login("a@example.com", "password-1234",
    { mfaCode: "123456", mfaCodeProvider: () => "123456" }), ValidationError);
  await assert.rejects(client.login("a@example.com", "password-1234",
    { mfaCode: "" }), ValidationError);
  assert.equal(calls.length, before);
});

// --------------------------------------------------------------- tables

test("table list: pagination, sort and filters encoded in query", async () => {
  const { client, calls } = clientWith(() =>
    ok({ rows: [{ id: 1, name: "Ram", balance: 500 }], limit: 20, offset: 40, total: 61 }));
  const page = await client.table("grahak").list({
    filters: { balance: { gte: 100 }, name: { contains: "Ram" } },
    sort: "-balance", limit: 20, offset: 40,
  });
  const url = new URL(calls[0].url);
  assert.equal(url.pathname, "/api/v1/tables/grahak/rows");
  assert.equal(url.searchParams.get("limit"), "20");
  assert.equal(url.searchParams.get("offset"), "40");
  assert.equal(url.searchParams.get("sort"), "-balance");
  assert.deepEqual(url.searchParams.getAll("filter"),
    ["balance:gte:100", 'name:contains:"Ram"']);
  assert.equal(page.total, 61);
  assert.equal(page.rows[0].name, "Ram");
});

test("limit is clamped to server cap 100; bad pagination rejected client-side", async () => {
  const { client, calls } = clientWith(() => ok({ rows: [], total: 0 }));
  await client.table("grahak").list({ limit: 5000 });
  assert.equal(new URL(calls[0].url).searchParams.get("limit"), "100");
  await assert.rejects(client.table("grahak").list({ limit: 0 }), ValidationError);
  await assert.rejects(client.table("grahak").list({ limit: 2.5 }), ValidationError);
  await assert.rejects(client.table("grahak").list({ offset: -1 }), ValidationError);
  assert.equal(calls.length, 1); // rejected ones never hit the wire
});

test("encodeFilters: all accepted shapes + in/is_null encoding", () => {
  assert.deepEqual(encodeFilters([["balance", "gte", 100]]), ["balance:gte:100"]);
  assert.deepEqual(
    encodeFilters([{ column: "name", operator: "eq", value: "Ram" }]),
    ['name:eq:"Ram"']);
  assert.deepEqual(encodeFilters({ name: "Ram" }), ['name:eq:"Ram"']);
  assert.deepEqual(encodeFilters({ id: { in: [1, 2, 3] } }),
    ["id:in:[1,2,3]"]);
  assert.deepEqual(encodeFilters({ phone: { is_null: true } }), ["phone:is_null:true"]);
  assert.deepEqual(encodeFilters(undefined), []);
  assert.throws(() => encodeFilters({ balance: { between: 5 } }), ValidationError);
  assert.throws(() => encodeFilters([["Bad Column", "eq", 1]]), ValidationError);
  assert.throws(() => encodeFilters({ id: { in: [] } }), ValidationError);
  assert.throws(() => encodeFilters({ name: null }), ValidationError);
});

test("table CRUD: shapes, {row} unwrapped, csrf sent", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/me")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" })
      : ok({ row: { id: 5, echo: call.method } }));
  const t = client.table("grahak");
  const created = await t.create({ name: "Ram", balance: 500 });
  assert.equal(created.id, 5);
  await t.get(5);
  await t.update(5, { balance: 750 });
  await t.delete("a/b c");
  const wire = calls.filter((c) => !c.url.endsWith("/auth/me"));
  assert.deepEqual(wire.map((c) => [c.method, c.url]), [
    ["POST", `${BASE}/api/v1/tables/grahak/rows`],
    ["GET", `${BASE}/api/v1/tables/grahak/rows/5`],
    ["PATCH", `${BASE}/api/v1/tables/grahak/rows/5`],
    ["DELETE", `${BASE}/api/v1/tables/grahak/rows/a%2Fb%20c`],
  ]);
  assert.deepEqual(JSON.parse(wire[0].body), { name: "Ram", balance: 500 });
  assert.deepEqual(JSON.parse(wire[2].body), { balance: 750 });
  assert.equal(wire[0].headers["X-CSRF-Token"], "csrf-1");
});

test("invalid table names rejected before any request (path injection guard)", async () => {
  const { client, calls } = clientWith(() => ok({}));
  for (const bad of ["../auth", "Grahak", "grahak;drop", "9table", "", "a b"]) {
    assert.throws(() => client.table(bad), ValidationError, bad);
  }
  assert.equal(calls.length, 0);
});

test("listAll paginates until total reached", async () => {
  const pages = [
    { rows: [{ id: 1 }, { id: 2 }], limit: 2, offset: 0, total: 3 },
    { rows: [{ id: 3 }], limit: 2, offset: 2, total: 3 },
  ];
  const { client, calls } = clientWith((call, n) => ok(pages[n - 1]));
  const ids = [];
  for await (const row of client.table("grahak").listAll({ pageSize: 2 })) {
    ids.push(row.id);
  }
  assert.deepEqual(ids, [1, 2, 3]);
  assert.equal(new URL(calls[1].url).searchParams.get("offset"), "2");
});

// --------------------------------------------------------------- files

test("file upload: RAW bytes, filename in query, {file} unwrapped", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/me")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" })
      : ok({ file: { id: "f1", original_name: "photo.png", size: 4 } }, 201));
  const blob = new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" });
  const rec = await client.files.upload(blob, { filename: "photo.png" });
  const wire = calls.filter((c) => !c.url.endsWith("/auth/me"));
  assert.equal(wire[0].method, "POST");
  assert.equal(wire[0].url, `${BASE}/api/v1/files?filename=photo.png`);
  assert.deepEqual([...wire[0].body], [137, 80, 78, 71]);
  assert.equal(wire[0].headers["Content-Type"], "image/png");
  assert.equal(rec.id, "f1");
});

test("file upload accepts Uint8Array + filename; rejects junk/bad ext", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/me")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" })
      : ok({ file: { id: "f2" } }, 201));
  await client.files.upload(new Uint8Array([1, 2, 3]), { filename: "data.csv" });
  const wire = calls.filter((c) => !c.url.endsWith("/auth/me"));
  assert.equal(wire[0].url, `${BASE}/api/v1/files?filename=data.csv`);
  await assert.rejects(client.files.upload(42), ValidationError);
  await assert.rejects(
    client.files.upload(new Uint8Array([1]), { filename: "x.exe" }),
    ValidationError);
});

test("file list + delete shapes", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/me")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" })
      : ok({ files: [] }));
  const list = await client.files.list({ limit: 10, offset: 5 });
  assert.equal(list.total, null); // server sends no total; never faked
  await client.files.delete("f9");
  const wire = calls.filter((c) => !c.url.endsWith("/auth/me"));
  const url = new URL(wire[0].url);
  assert.equal(url.pathname, "/api/v1/files");
  assert.equal(url.searchParams.get("limit"), "10");
  assert.equal(url.searchParams.get("offset"), "5");
  assert.deepEqual([wire[1].method, wire[1].url],
    ["DELETE", `${BASE}/api/v1/files/f9`]);
});

test("file download: binary blob, content-type, RFC5987 Hindi filename", async () => {
  const { client, calls } = clientWith(() => new Response(
    new Uint8Array([37, 80, 68, 70]), // %PDF
    { status: 200, headers: {
        "content-type": "application/pdf",
        "content-disposition":
          "attachment; filename=\"bill.pdf\"; filename*=UTF-8''%E0%A4%AC%E0%A4%BF%E0%A4%B2.pdf",
      } }));
  const out = await client.files.download("f1");
  assert.equal(calls[0].url, `${BASE}/api/v1/files/f1`);
  assert.equal(out.contentType, "application/pdf");
  assert.equal(out.filename, "बिल.pdf");
  assert.equal(out.size, 4);
  assert.deepEqual([...new Uint8Array(await out.blob.arrayBuffer())],
    [37, 80, 68, 70]);
});

test("file download error envelope maps to typed error (not a blob)", async () => {
  const { client } = clientWith(() => err(404, {
    code: "not_found", message_hi: "फ़ाइल नहीं मिली।",
    message_hinglish: "File nahi mili.", message_en: "File not found.",
  }));
  await assert.rejects(client.files.download("nope"), (e) => {
    assert.ok(e instanceof NotFoundError);
    assert.equal(e.messageHi, "फ़ाइल नहीं मिली।");
    return true;
  });
});

// --------------------------------------------------------------- errors

test("error envelope: Hindi message preserved verbatim, typed by status", async () => {
  const cases = [
    [400, ValidationError], [401, AuthError], [403, PermissionError],
    [404, NotFoundError], [409, ConflictError], [500, ServerError],
  ];
  for (const [status, Cls] of cases) {
    const { client } = clientWith(() => err(status, {
      code: "some_code",
      message_hi: "कुछ गड़बड़ हुई।",
      message_hinglish: "Kuch gadbar hui.",
      message_en: "Something went wrong.",
    }, { "x-request-id": "rid-42" }));
    await assert.rejects(client.me(), (e) => {
      assert.ok(e instanceof Cls, `HTTP ${status}`);
      assert.ok(e instanceof GharBaseError);
      assert.equal(e.status, status);
      assert.equal(e.code, "some_code");
      assert.equal(e.message, "कुछ गड़बड़ हुई।"); // Hindi first, untouched
      assert.equal(e.messageHi, "कुछ गड़बड़ हुई।");
      assert.equal(e.messageHinglish, "Kuch gadbar hui.");
      assert.equal(e.messageEn, "Something went wrong.");
      assert.equal(e.requestId, "rid-42");
      return true;
    });
  }
});

test("429 maps to RateLimitError with Retry-After seconds", async () => {
  const { client } = clientWith(() => err(429, {
    code: "rate_limited", message_hi: "बहुत ज़्यादा कोशिशें। थोड़ी देर रुको।",
  }, { "retry-after": "90" }));
  await assert.rejects(client.login("a@example.com", "password-1234"), (e) => {
    assert.ok(e instanceof RateLimitError);
    assert.equal(e.retryAfterSeconds, 90);
    assert.equal(e.messageHi, "बहुत ज़्यादा कोशिशें। थोड़ी देर रुको।");
    return true;
  });
});

test("non-JSON 5xx and missing-envelope 200 are honest typed errors", async () => {
  const a = clientWith(() => new Response("<html>proxy error</html>",
    { status: 502, headers: { "content-type": "text/html" } }));
  await assert.rejects(a.client.me(), (e) =>
    e instanceof ServerError && e.status === 502);

  const b = clientWith(() => jsonResponse(200, { hello: "world" }));
  await assert.rejects(b.client.me(), ProtocolError);

  const c = clientWith(() => new Response("not json", { status: 200 }));
  await assert.rejects(c.client.me(), ProtocolError);
});

test("204 / empty ok body returns null; ok:true without data returns null", async () => {
  const a = clientWith(() => new Response(null, { status: 204 }));
  assert.equal(await a.client.table("grahak").delete(1), null);
  const b = clientWith(() => jsonResponse(200, { ok: true }));
  assert.equal(await b.client.me(), null);
});

test("network failure wraps as NetworkError with cause; timeout as TimeoutError", async () => {
  const boom = new TypeError("fetch failed");
  const a = clientWith(() => { throw boom; });
  await assert.rejects(a.client.me(), (e) =>
    e instanceof NetworkError && e.cause === boom && e.code === "network_error");

  const hanging = (call) => new Promise((_, reject) => {
    call.init.signal.addEventListener("abort",
      () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
  });
  const b = clientWith(hanging, { timeoutMs: 20 });
  await assert.rejects(b.client.me(), (e) =>
    e instanceof TimeoutError && e.code === "timeout");
});

test("caller's own AbortSignal passes through untouched (not wrapped)", async () => {
  const controller = new AbortController();
  const { client } = clientWith((call) => new Promise((_, reject) => {
    call.init.signal.addEventListener("abort", () => reject(call.init.signal.reason));
  }));
  const pending = client.me({ signal: controller.signal });
  const reason = new Error("user ne roka");
  controller.abort(reason);
  await assert.rejects(pending, (e) => e === reason);
});

test("baseUrl trailing slash trimmed; relative baseUrl works same-origin", async () => {
  const a = clientWith(() => ok({ user: null }), { baseUrl: `${BASE}///` });
  await a.client.me();
  assert.equal(a.calls[0].url, `${BASE}/api/v1/auth/me`);

  const b = clientWith(() => ok({ user: null }), { baseUrl: "" });
  await b.client.me();
  assert.equal(b.calls[0].url, "/api/v1/auth/me");
});

// --------------------------------------------------------------- SSE

test("parseSSE: server frame shape (id/event/JSON data), heartbeat skipped", () => {
  const text =
    ": heartbeat\n\n" +
    'id: 7\nevent: row.created\ndata: {"table":"grahak","id":5,"name":"राम"}\n\n' +
    'id: 8\nevent: row_updated\ndata: {"table":"grahak","id":5}\n\n';
  const events = parseSSE(text);
  assert.equal(events.length, 2);
  assert.deepEqual(events[0], {
    id: "7", event: "row.created",
    data: { table: "grahak", id: 5, name: "राम" }, retry: null,
  });
  assert.equal(events[1].id, "8");
});

test("SSEParser: chunk-split frames, CRLF, multi-line data, raw text data", () => {
  const parser = new SSEParser();
  let events = [];
  const wire = "event: note\r\ndata: pehli line\r\ndata: dusri line\r\n\r\n" +
    "data: {\"a\":1}\n\n";
  // Feed 3 chars at a time — splits inside CRLF and inside JSON.
  for (let i = 0; i < wire.length; i += 3) {
    events = events.concat(parser.push(wire.slice(i, i + 3)));
  }
  events = events.concat(parser.end());
  assert.equal(events.length, 2);
  assert.equal(events[0].event, "note");
  assert.equal(events[0].data, "pehli line\ndusri line"); // not JSON: raw kept
  assert.deepEqual(events[1].data, { a: 1 });
  assert.equal(events[1].event, "message"); // default event name
});

test("SSEParser: retry hint, id persists, lone-CR lines, final flush", () => {
  const events = parseSSE("retry: 2500\rid: 3\rdata: {}\r\rdata: {}\n\n");
  assert.equal(events.length, 2);
  assert.equal(events[0].retry, 2500);
  assert.equal(events[0].id, "3");
  assert.equal(events[1].id, "3"); // Last-Event-ID semantics

  const flushed = parseSSE("event: last\ndata: {\"x\":2}"); // no trailing blank
  assert.equal(flushed.length, 1);
  assert.deepEqual(flushed[0].data, { x: 2 });
});

function sseResponse(frames) {
  const stream = new ReadableStream({
    start(controller) {
      const enc = new TextEncoder();
      for (const f of frames) controller.enqueue(enc.encode(f));
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200, headers: { "content-type": "text/event-stream" },
  });
}

test("subscribe: streams events with auth header, close() stops cleanly", async () => {
  const { client, calls } = clientWith(() => sseResponse([
    ": heartbeat\n\n",
    'id: 1\nevent: row.created\ndata: {"id":5}\n\n',
    'id: 2\nevent: row.deleted\ndata: {"id":5}\n\n',
  ]), { token: "tok-rt" });
  const seen = [];
  const sub = client.subscribe("grahak", (ev) => seen.push(ev),
    { reconnect: false });
  await assert.rejects(sub.done, NetworkError); // stream ended, no reconnect
  assert.equal(calls[0].url, `${BASE}/api/v1/events?table=grahak`);
  assert.equal(calls[0].headers.Accept, "text/event-stream");
  assert.equal(calls[0].headers.Cookie, "gb_session=tok-rt");
  assert.deepEqual(seen.map((e) => [e.id, e.event]),
    [["1", "row.created"], ["2", "row.deleted"]]);
  assert.equal(sub.lastEventId, "2");
});

test("subscribe: reconnects with Last-Event-ID after stream drop", async () => {
  const { client, calls } = clientWith((call, n) => n === 1
    ? sseResponse(['id: 10\nevent: row.created\ndata: {"id":1}\n\n'])
    : sseResponse(['id: 11\nevent: row.created\ndata: {"id":2}\n\n']),
    { token: "tok-rt" });
  const seen = [];
  const errors = [];
  const sub = client.subscribe("grahak", (ev) => {
    seen.push(ev);
    if (seen.length === 2) sub.close();
  }, { reconnectDelayMs: 1, onError: (e) => errors.push(e) });
  await sub.done; // close() => resolves, no throw
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers["Last-Event-ID"], "10");
  assert.deepEqual(seen.map((e) => e.id), ["10", "11"]);
  assert.equal(errors.length, 1);
  assert.ok(errors[0] instanceof NetworkError);
});

test("subscribe: 401 is fatal — no reconnect loop, Hindi error surfaces", async () => {
  const { client, calls } = clientWith(() => err(401, {
    code: "unauthorized", message_hi: "पहले login करो।",
    message_hinglish: "Pehle login karo.", message_en: "Login required.",
  }));
  const sub = client.subscribe("grahak", () => {}, { reconnectDelayMs: 1 });
  await assert.rejects(sub.done, (e) =>
    e instanceof AuthError && e.messageHi === "पहले login करो।");
  assert.equal(calls.length, 1);
});

test("subscribe validates target and callback", () => {
  const { client } = clientWith(() => ok({}));
  assert.throws(() => client.subscribe("../etc", () => {}), ValidationError);
  assert.throws(() => client.subscribe("grahak", null), ValidationError);
});

// ------------------------------------------------- Task 132 new surfaces

test("referenceOptions + searchHi shapes", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.includes("reference-options")
      ? ok({ options: [{ id: 1, label: "राम" }], total: 1, truncated: false })
      : ok({ rows: [], total: 0 }));
  const data = await client.table("udhaar")
    .referenceOptions("grahak_id", { query: "राम", limit: 10, selected: 1 });
  assert.deepEqual(data.options, [{ id: 1, label: "राम" }]);
  assert.ok(calls[0].url.includes(
    "/api/v1/tables/udhaar/reference-options/grahak_id?"));
  assert.ok(calls[0].url.includes("selected=1"));
  await client.searchHi("grahak", "name", "kitab");
  assert.ok(decodeURIComponent(calls[1].url).includes("name:search_hi:"));
  assert.deepEqual(encodeFilters([["name", "search_hi", "किताब"]]),
    ['name:search_hi:"किताब"']);
  await assert.rejects(client.searchHi("grahak", "name", " "),
    ValidationError);
  await assert.rejects(
    client.referenceOptions("udhaar", "grahak_id", { limit: 0 }),
    ValidationError);
});

test("csv preview/import/export + importCsvFile", async () => {
  const { client, calls } = clientWith((call) => {
    if (call.url.endsWith("/auth/me")) {
      return ok({ user: { id: "u1" }, csrf_token: "csrf-1" });
    }
    if (call.url.includes("/export.csv")) {
      return new Response("\uFEFFid,name\r\n1,राम\r\n", {
        status: 200,
        headers: { "content-type": "text/csv",
          "content-disposition": 'attachment; filename="grahak.csv"',
          "x-gharbase-exported-rows": "1",
          "x-gharbase-total-rows": "5",
          "x-gharbase-truncated": "true" } });
    }
    if (call.url.includes("/api/v1/files?")) {
      return ok({ file: { id: "f9" } }, 201);
    }
    const body = JSON.parse(call.body);
    const plan = { file_id: body.file_id, valid_count: 1, error_count: 1 };
    if (call.url.endsWith("/import")) {
      Object.assign(plan, { mode: body.mode, imported: 1 });
    }
    return ok({ import: plan });
  });
  const plan = await client.previewCsvImport("grahak", "f9",
    { mapping: { Naam: "name" } });
  assert.equal(plan.valid_count, 1);
  assert.ok(calls.some((c) => c.url.endsWith("/tables/grahak/import/preview")));
  const done = await client.table("grahak")
    .importCsv("f9", { mode: "skip_errors" });
  assert.equal(done.imported, 1);
  await assert.rejects(client.importCsv("grahak", "f9", { mode: "x" }),
    ValidationError);
  const out = await client.exportCsv("grahak");
  assert.equal(out.filename, "grahak.csv");
  assert.deepEqual([out.exportedRows, out.totalRows, out.truncated],
    [1, 5, true]);
  assert.ok(out.text.includes("राम") && !out.text.startsWith("\uFEFF"));
  const viaFile = await client.importCsvFile("grahak",
    new TextEncoder().encode("name\nराम\n"));
  assert.equal(viaFile.imported, 1);
});

test("webhook admin CRUD, secret once, key never sent", async () => {
  const { client, calls } = clientWith((call) => {
    if (call.url.endsWith("/auth/me")) {
      return ok({ user: { id: "u1" }, csrf_token: "csrf-1" });
    }
    if (call.method === "POST" && call.url.endsWith("/webhooks")) {
      return ok({ webhook: { id: "w1" }, signing_secret: "whsec-once" }, 201);
    }
    if (call.url.endsWith("/rotate-secret")) {
      return ok({ webhook: { id: "w1" }, signing_secret: "whsec-new" });
    }
    if (call.url.endsWith("/test")) {
      return ok({ delivery: { id: "d1", status: "delivered" } }, 202);
    }
    if (call.method === "PATCH") {
      return ok({ webhook: { id: "w1", ...JSON.parse(call.body) } });
    }
    if (call.method === "DELETE") return ok({ deleted: true, id: "w1" });
    if (call.url.endsWith("/webhooks/w1")) {
      return ok({ webhook: { id: "w1" }, deliveries: [] });
    }
    return ok({ webhooks: [{ id: "w1" }], counts: { endpoints: 1 } });
  }, { apiKey: "key-1" });
  const created = await client.webhooks.create(
    "dukaan-hook", "https://example.com/hook",
    { events: ["row.created"], tables: ["grahak"], fields: ["name"] });
  assert.equal(created.signing_secret, "whsec-once");
  assert.ok(calls.every((c) => c.headers.Authorization === undefined));
  assert.equal((await client.listWebhooks()).counts.endpoints, 1);
  assert.deepEqual((await client.getWebhook("w1")).deliveries, []);
  assert.equal((await client.updateWebhook("w1", { enabled: false })).enabled,
    false);
  await assert.rejects(client.updateWebhook("w1", { secret: "x" }),
    ValidationError);
  assert.equal((await client.rotateWebhookSecret("w1")).signing_secret,
    "whsec-new");
  assert.equal((await client.testWebhook("w1")).delivery.status, "delivered");
  assert.equal((await client.deleteWebhook("w1")).deleted, true);
});
