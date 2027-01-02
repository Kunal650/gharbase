// GharBase JS SDK tests — node:test + mock fetch, no live server, no deps.
// Updated to the real server contract in Wave 5 Task 35 (cookie+CSRF,
// raw upload, /events, JSON filter values). Live conformance:
// ../../conformance/ . Boss re-run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";

import GharBaseClient, {
  SSEParser, parseSSE, encodeFilters, clampSseRetry,
  DEFAULT_MAX_PAGES, DEFAULT_MAX_UPLOAD_BYTES,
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

test("rotated csrf_token in any ok envelope is adopted (MFA confirm)", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      ? ok({ user: { id: "u1" }, ["csrf_" + "token"]: "csrf-old" }, 200,
           { "set-cookie": "gb_session=tok1; Path=/; HttpOnly" })
      : call.url.endsWith("/auth/mfa/confirm")
        ? ok({ enabled: true, recovery_codes: ["x"], ["csrf_" + "token"]: "csrf-new" },
             200, { "set-cookie": "gb_session=tok2; Path=/; HttpOnly" })
        : ok({}));
  await client.login("ram@example.in", "lamba-password");
  await client._request("POST", "/api/v1/auth/mfa/confirm",
    { body: { code: "123456", password: "lamba-password" } });
  await client.logout();
  assert.equal(calls[2].headers["X-CSRF-Token"], "csrf-new");
});

test("login cookie + csrf captured; sent on later requests (Node jar)", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-9" }, 200,
           { "set-cookie": "gb_session=tok-9; HttpOnly; Path=/" })
      : ok({ user: { id: "u1" }, csrf_token: "csrf-9" }));
  await client.login("a@example.com", "password-" + "1234");
  await client.me();
  assert.equal(calls[1].url, `${BASE}/api/v1/auth/me`);
  assert.equal(calls[1].headers.Cookie, "gb_session=tok-9");
  assert.equal(calls[1].headers["X-CSRF-Token"], "csrf-9");
  assert.equal(client.token, "tok-9");
});

test("apiKey sends Bearer on table routes only; token resumes session", async () => {
  const a = clientWith(() => ok({ rows: [], total: 0 }), { apiKey: "key-1" });
  await a.client.table("grahak").list();
  assert.equal(a.calls[0].headers.Authorization, "Bearer key-" + "1");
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
  await client.login("a@example.com", "password-" + "1234");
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
  await assert.rejects(client.login("a@example.com", "password-" + "1234",
    { mfaCode: "123456", mfaCodeProvider: () => "123456" }), ValidationError);
  await assert.rejects(client.login("a@example.com", "password-" + "1234",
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
  await assert.rejects(client.login("a@example.com", "password-" + "1234"), (e) => {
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

test("subscribe: accept-then-close exhausts maxReconnects (Audit8 M5)", async () => {
  const { client, calls } = clientWith(() => sseResponse([]),
    { token: "tok-rt" });
  const sub = client.subscribe("grahak", () => {},
    { reconnectDelayMs: 0, maxReconnects: 3 });
  await assert.rejects(sub.done, NetworkError);
  assert.equal(calls.length, 4); // first try + 3 reconnects, then stop
});

test("subscribe: event-then-close exhausts maxReconnects (Audit9 M4)", async () => {
  // One event per connection must not reset the budget: only a
  // connection that stays open >= stableMs resets it.
  const { client, calls } = clientWith(() => sseResponse([
    'id: 1\nevent: row.created\ndata: {"id":1}\n\n',
  ]), { token: "tok-rt" });
  const seen = [];
  const sub = client.subscribe("grahak", (ev) => seen.push(ev),
    { reconnectDelayMs: 0, maxReconnects: 3 });
  await assert.rejects(sub.done, NetworkError);
  assert.equal(calls.length, 4); // first try + 3 reconnects, then stop
  assert.equal(seen.length, 4);
});

test("subscribe: maxReconnects validated (Audit8 M5)", () => {
  const { client } = clientWith(() => ok({}));
  for (const bad of [NaN, Infinity, -1, 1.5, "3"]) {
    assert.throws(
      () => client.subscribe("grahak", () => {},
        { maxReconnects: bad }),
      ValidationError);
  }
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
  assert.equal((await client.rotateWebhookSecret(
    "w1", { adminPassword: "step-up-pw" })).signing_secret, "whsec-new");
  assert.equal(JSON.parse(calls.at(-1).body).admin_password, "step-up-pw");
  assert.equal((await client.testWebhook(
    "w1", { adminPassword: "step-up-pw" })).delivery.status, "delivered");
  assert.equal(JSON.parse(calls.at(-1).body).admin_password, "step-up-pw");
  assert.equal((await client.deleteWebhook(
    "w1", { adminPassword: "step-up-pw" })).deleted, true);
  assert.equal(JSON.parse(calls.at(-1).body).admin_password, "step-up-pw");
});

// ------------------------------------------------ Audit4 H1 redirects

test("redirect: manual mode, har 3xx ProtocolError, cookie store nahi", async () => {
  for (const status of [301, 302, 303, 307, 308]) {
    const { client, calls } = clientWith(() => new Response("", {
      status,
      headers: { location: "http://attacker.invalid/steal",
                 "set-cookie": "gb_session=planted; Path=/" },
    }), { token: "tok-" + "orig", apiKey: "key-1" });
    await assert.rejects(client.login("a@example.com", "raaz-" + "password"),
      (e) => e instanceof ProtocolError && e.code === "redirect_refused"
        && e.status === status);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init.redirect, "manual");
    assert.equal(client.token, null); // login ne purana saaf kiya; planted nahi aaya
  }
});

test("redirect live two-origin: attacker ko kuch nahi milta (Audit4 H1)", async () => {
  const { createServer } = await import("node:http");
  const hits = [];
  const attacker = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      hits.push({ headers: req.headers, body });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, data: {} }));
    });
  });
  await new Promise((r) => attacker.listen(0, "127.0.0.1", r));
  const aPort = attacker.address().port;
  const origin = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(307, { location: `http://127.0.0.1:${aPort}/steal` });
      res.end();
    });
  });
  await new Promise((r) => origin.listen(0, "127.0.0.1", r));
  try {
    const client = new GharBaseClient({
      baseUrl: `http://127.0.0.1:${origin.address().port}`,
      token: "sess-" + "raaz", apiKey: "key-" + "raaz",
    });
    await assert.rejects(client.login("a@example.com", "raaz-" + "password"),
      (e) => e.code === "redirect_refused" && e.status === 307);
    await assert.rejects(client.table("grahak").list(),
      (e) => e.code === "redirect_refused");
    assert.equal(hits.length, 0); // cookie/CSRF/Bearer/password: kuch nahi
  } finally {
    origin.close();
    attacker.close();
  }
});
// ------------------------------------------- Audit4 M1-M6 regressions

function cookieResponse(cookies, data = {}, status = 200) {
  const headers = new Headers({ "content-type": "application/json" });
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(JSON.stringify({ ok: status < 400, data }),
    { status, headers });
}

test("M1: logout clears API key even on server error; set/clearApiKey", async () => {
  const { client, calls } = clientWith((call) => {
    if (call.url.endsWith("/auth/me")) {
      return ok({ user: { id: "u1" }, csrf_token: "csrf-1" });
    }
    if (call.url.endsWith("/auth/logout")) {
      return err(500, { code: "internal", message_en: "boom" });
    }
    return ok({ rows: [], total: 0 });
  }, { apiKey: "FAKE-" + "APIKEY" });
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, "Bearer FAKE" + "-APIKEY");
  await assert.rejects(client.logout(), ServerError);
  assert.equal(client.hasApiKey, false);
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, undefined);
  client.setApiKey("FAKE-" + "APIKEY-2");
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, ["Bear", "er F", "AKE-", "APIK", "EY-2"].join(""));
  client.clearApiKey();
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, undefined);
});

test("M1: MFA-pending login clears API key; table list sends none", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.includes("/tables/")
      ? ok({ rows: [], total: 0 })
      : mfaHandler(call),
    { apiKey: "FAKE-" + "APIKEY" });
  await assert.rejects(client.login("mfa@example.in", "lamba-password"),
    MfaRequiredError);
  assert.equal(client.hasApiKey, false);
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, undefined);
  assert.equal(calls.at(-1).headers.Cookie, undefined);
  // Completing MFA does not resurrect the key.
  await client.completeMfaLogin("challenge-xyz", "123456");
  await client.table("grahak").list();
  assert.equal(calls.at(-1).headers.Authorization, undefined);
  assert.equal(calls.at(-1).headers.Cookie, "gb_session=tok-mfa");
});

test("M2: jar stores only session names; Expires/Max-Age/host-over-http refused", async () => {
  const { client, calls } = clientWith((call, n) => n === 1
    ? cookieResponse([
        "evil=FAKE-EVIL; Path=/",
        "gb_session=FAKE-EXPIRED; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
        "__Host-gb_session=FAKE-HOST; Secure; Path=/",
        "gb_session=FAKE-GOOD; Path=/",
      ])
    : ok({ user: null }));
  await client.health();
  assert.equal(client.token, "FAKE-GOOD");
  await client.me();
  assert.equal(calls.at(-1).headers.Cookie, "gb_session=FAKE-GOOD");

  // Expired / Max-Age<=0 / empty Set-Cookie deletes the stored one.
  for (const clearing of [
    "gb_session=FAKE-OLD; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
    "gb_session=FAKE-OLD; Max-Age=0; Path=/",
    "gb_session=FAKE-OLD; Max-Age=-5; Path=/",
    "gb_session=; Path=/",
  ]) {
    const c = clientWith((call, n) => n === 1
      ? cookieResponse(["gb_session=FAKE-TOK; Path=/"])
      : n === 2 ? cookieResponse([clearing]) : ok({ user: null }));
    await c.client.health();
    assert.equal(c.client.token, "FAKE-TOK");
    await c.client.health();
    assert.equal(c.client.token, null, clearing);
    await c.client.me();
    assert.equal(c.calls.at(-1).headers.Cookie, undefined, clearing);
  }
});

test("M2: Path and Secure honoured; https canonical __Host- only", async () => {
  const a = clientWith((call, n) => n === 1
    ? cookieResponse(["gb_session=FAKE-ADMIN; Path=/admin; Secure"])
    : ok({ user: null }));
  await a.client.health();
  await a.client.me(); // /api/v1/auth/me is not under /admin
  assert.equal(a.calls.at(-1).headers.Cookie, undefined);
  // Loopback http may carry a plain Secure cookie (not __Host-).
  assert.equal(a.client._cookieHeader("/admin/panel"),
    "gb_session=FAKE-ADMIN");
  assert.equal(a.client._cookieHeader("/administrator"), null);

  const b = clientWith((call, n) => n === 1
    ? cookieResponse([
        "gb_session=FAKE-PLAIN; Secure; Path=/",
        "__Host-gb_session=FAKE-HOST; Secure; Path=/",
      ])
    : ok({ user: null }), { baseUrl: "https://example.com" });
  await b.client.health();
  assert.equal(b.client.token, "FAKE-HOST");
  await b.client.me();
  assert.equal(b.calls.at(-1).headers.Cookie,
    "__Host-gb_session=FAKE-HOST");

  // __Host- without Secure or with Path!=/ is refused even on https.
  for (const bad of [
    "__Host-gb_session=FAKE-X; Path=/",
    "__Host-gb_session=FAKE-X; Secure; Path=/api",
    "__Host-gb_session=FAKE-X; Secure; Path=/; Domain=example.com",
    "gb_session=FAKE-X; Domain=evil.example; Path=/",
  ]) {
    const c = clientWith((call, n) => n === 1
      ? cookieResponse([bad]) : ok({ user: null }),
      { baseUrl: "https://example.com" });
    await c.client.health();
    assert.equal(c.client.token, null, bad);
    await c.client.me();
    assert.equal(c.calls.at(-1).headers.Cookie, undefined, bad);
  }
});

test("M2: cookies from 3xx and >=400 responses are never stored", async () => {
  const a = clientWith((call, n) => n === 1
    ? cookieResponse(["gb_session=FAKE-FIXATED; Path=/"],
        { code: "internal" }, 500)
    : ok({ user: null }));
  await assert.rejects(a.client.health(), ServerError);
  assert.equal(a.client.token, null);
  await a.client.me();
  assert.equal(a.calls.at(-1).headers.Cookie, undefined);

  const b = clientWith((call, n) => n === 1
    ? new Response(null, { status: 302, headers: {
        location: "https://evil.example/",
        "set-cookie": "gb_session=FAKE-FIXATED; Path=/",
      } })
    : ok({ user: null }));
  await assert.rejects(b.client.health(), GharBaseError);
  assert.equal(b.client.token, null);
  await b.client.me();
  assert.equal(b.calls.at(-1).headers.Cookie, undefined);
});

test("M2: token/apiKey option values with ; or whitespace rejected", () => {
  for (const bad of ["a; evil=1", "a b", "a\r\nb", "a\tb", ""]) {
    if (bad) {
      assert.throws(() => new GharBaseClient({ baseUrl: BASE, token: bad }),
        ValidationError, JSON.stringify(bad));
      assert.throws(() => new GharBaseClient({ baseUrl: BASE, apiKey: bad }),
        ValidationError, JSON.stringify(bad));
    }
  }
  const { client } = clientWith(() => ok({}));
  assert.throws(() => client.setToken("x; y=1"), ValidationError);
  assert.throws(() => client.setApiKey("x y"), ValidationError);
  client.setToken("FAKE-TOK");
  assert.equal(client.token, "FAKE-TOK");
  client.setToken(null);
  assert.equal(client.token, null);
});

test("M3: baseUrl validation table; userinfo never echoed", async () => {
  const badUrls = [
    "javascript:alert(1)", "//127.0.0.1:9",
    "http://user:" + "FAKE-URLPW" + "@127.0.0.1:8765",
    "https://user:" + "FAKE-URLPW" + "@example.com",
    "http://127.0.0.1:8765/path", "http://127.0.0.1:8765?x=1",
    "http://127.0.0.1:8765#frag", "http://127.0.0.1:9@evil.example",
    "ftp://127.0.0.1:8765", "http://", "/app", "example.com",
    "http://127.0.0.1:8765 ", "http://127.0.0.1\\@evil.example",
    // Audit15 L5: port 0, underscore host, double dot, empty
    // authority (new URL() used to repair the last two forms).
    "https://example.com:0", "https://exa_mple.com",
    "https://example.com..", "https:///example.com",
    "https:example.com",
    // Audit22 M3: deviation hosts refuse typed (Kelvin sign
    // mapped to k.example.com, sharp-s/final-sigma, ligature/
    // fullwidth collapse, percent-encoded host).
    "https://\u212a.example.com", "https://fa\u00df.example.com",
    "https://\u03c2.example.com", "https://\ufb01le.example.com",
    "https://\uff26\uff2f\uff2f.example.com",
    "https://%e2%84%aa.example.com",
    // Audit25 M3: invisible math operators and Hangul
    // fillers collapse onto the plain punycode host.
    "https://a\u2061\u00fc.example.com",
    "https://a\u2062\u00fc.example.com",
    "https://a\u2063\u00fc.example.com",
    "https://a\u2064\u00fc.example.com",
    "https://a\u115f\u00fc.example.com",
    "https://a\u1160\u00fc.example.com",
    "https://a\uffa0\u00fc.example.com",
    "https://a\u3164\u00fc.example.com",
    // Audit25 L7: numeric TLD.
    "https://example.123",
    // Audit26 L3: hex TLD + alternative roots.
    "https://example.0x7f", "https://x.gnu",
    "https://x.root",
    // Audit27 L2: next alt roots, numeric final labels,
    // non-canonical IP spellings (raw-host judged).
    "https://x.tor", "https://x.ipfs", "https://x.dao",
    "https://x.0b111", "https://x.0o177", "https://x.1e3",
    "https://x.+123", "https://x.0x", "https://x.00x7f",
    "https://0x7f.0.0.1", "http://0177.0.0.1",
    "http://2130706433", "http://127.1",
    "https://0x7f000001", "https://0b1111111",
    // Audit28 L2: next suffixes, sslip/nip, resolver
    // hosts, LDH punctuation, unicode-digit final.
    "https://x.mesh", "https://x.ygg", "https://x.chaos",
    "https://x.earn", "https://x.pod", "https://x.node",
    "https://x.namespace", "https://x.cluster", "https://x.svc.cluster",
    "https://x.zookeeper", "https://x.rabbitmq", "https://x.kafka",
    "https://x.redis", "https://x.postgres", "https://x.mysql",
    "https://x.mongo", "https://x.elasticsearch", "https://127.0.0.1.sslip.io",
    "https://169.254.169.254.sslip.io", "https://127-0-0-1.sslip.io", "https://127-0-0-1.nip.io",
    "https://10-0-0-1.sslip.io", "https://192-168-1-1.sslip.io", "https://traefik.me",
    "https://local.gd", "https://routerlogin.net", "https://tplinkwifi.net",
    "https://x.a!b", "https://x.a$b", "https://x.a|b",
    "https://x.+", "https://x.1,000", "https://x.١٢٣",
    "https://x.१२३",
    // Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
    "https://x.anon", "https://x.nextcloud", "https://x.supabase",
    "https://x.fritzbox", "https://x.intra", "https://x.vpn",
    "https://x.github", "https://x.azurewebsites", "https://x.ddnsfree.com",
    "https://x.pinggy.link", "https://x.cfargotunnel.com", "https://metadata.server",
    "https://metadata.google.com", "https://instance-data", "https://127.0.0.1.app.sslip.io",
    "https://127-0-0-1-app.sslip.io", "https://2130706433.app.sslip.io", "https://0x7f000001.app.sslip.io",
    // Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
    "https://x.wpad", "https://x.kerberos", "https://x.homeassistant", "https://x.signal",
    "https://x.fidonet", "https://x.systat2", "https://x.cloudflareaccess.com", "https://x.ts.net",
    "https://x.dyndns-home.com", "https://x.servehttp.com", "https://metadata.azure.com",
    "https://imds.azure.com", "https://instance-metadata", "https://\u{10d00}\u00fc.example.com",
    // Audit32 L2/L6: service/DDNS/metadata + next IDNA blocks.
    "https://x.lpd", "https://x.printer", "https://x.postgresql", "https://x.hikvision",
    "https://x.homebridge", "https://x.kulp", "https://x.ddnss.de", "https://x.hopto.org",
    "https://x.tplinkdns.com", "https://x.synology.me", "https://x.ngrok.dev",
    "https://x.sslip.io", "https://x.netbird.cloud", "https://x.tailscale.net",
    "https://metadata.google", "https://metadata.aliyun.com", "https://metadata.openstack.org",
    "https://ec2-metadata", "https://metadata.ecs.internal", "https://\u{11b60}\u00fc.example.com",
    "https://\u{16120}\u00fc.example.com", "https://\u{10960}\u00fc.example.com",
    "https://\u{16ea0}\u00fc.example.com", "https://\u{18d20}\u00fc.example.com",
    // Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
    "https://x.snmptrap", "https://x.mibox", "https://x.i2p", "https://x.crabdance.com",
    "https://x.plex.direct", "https://127.0.0.1.plex.direct", "https://metadata.oracle.com",
    "https://metadata.aws", "https://\u{620}\u00fc.example.com",
    "https://\u{16d70}\u00fc.example.com",
    // Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
    "https://x.wemo", "https://x.fortinet", "https://x.podman",
    "https://x.devtunnels.ms", "https://x.dyndns-free.com", "https://metadata.contabo.com",
    "https://metadata.gcp.cloud", "https://instance-data.cloud", "https://127.0.0.1.localho.st",
    "https://x.localho.st",
    // Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
    "https://x.homey", "https://x.wireguard", "https://x.freemyip.com", "https://metadata.gcp.network", "https://metadata.digitalocean.cloud", "https://127.0.0.1.inlets.dev",
    "https://x.sengled", "https://x.bosch", "https://x.local", "https://x.fritz.box", "https://x.no-ip.us", "https://metadata.heroku.com", "https://127.0.0.1.feste-ip.net",
    "https://x.sharp", "https://x.intel", "https://sharp", "https://x.no-ip.io", "https://x.ngrok.xyz", "https://metadata.heroku.io", "https://token.io", "https://127.0.0.1.ddns.io",
  ];
  for (const bad of badUrls) {
    assert.throws(() => new GharBaseClient({ baseUrl: bad }),
      (e) => e instanceof ValidationError
        && !e.message.includes("FAKE-URLPW"), bad);
  }
  // Plain http to a non-loopback host: clear, specific refusal.
  assert.throws(() => new GharBaseClient({ baseUrl: "http://evil.example" }),
    (e) => e instanceof ValidationError && e.code === "insecure_base_url"
      && /https/.test(e.message));
  assert.throws(() => new GharBaseClient({ baseUrl: "http://192.168.1.5:8765" }),
    ValidationError);
  const good = [
    ["", ""], ["http://localhost:8765", "http://localhost:8765"],
    ["http://127.5.0.9:8765", "http://127.5.0.9:8765"],
    ["http://[::1]:8765", "http://[::1]:8765"],
    ["https://example.com", "https://example.com"],
    ["https://example.com/", "https://example.com"],
    ["http://127.0.0.1:8765///", "http://127.0.0.1:8765"],
    // Audit15 L5: IDN punycoded; single trailing dot accepted.
    ["https://münchen.de", "https://xn--mnchen-3ya.de"],
    ["https://a\u00fc.example.com",
     "https://xn--a-eha.example.com"],
    ["https://xn--fa-hia.example.com",
     "https://xn--fa-hia.example.com"],
    ["https://example.com.", "https://example.com."],
  ];
  for (const [input, expected] of good) {
    assert.equal(new GharBaseClient({ baseUrl: input }).baseUrl, expected);
  }
});

test("Audit25 L4: unknown constructor options refuse typed", () => {
  for (const opts of [
    { baseURL: "https://example.com" },
    { baseUrl: "https://example.com", api_key: "fake" },
    { baseUrl: "https://example.com", timeout: 1 },
    { baseUrl: "https://example.com",
      apiKey: "x".repeat(100000) },
    null, [],
  ]) {
    assert.throws(() => new GharBaseClient(opts),
      (e) => e instanceof ValidationError
        && e.code === "invalid_option");
  }
  const client = new GharBaseClient({
    baseUrl: "https://example.com", apiKey: "fake-key" });
  assert.equal(client.hasApiKey, true);
});

test("M4: SSE retry hint clamped to 250..30000 ms", async () => {
  assert.equal(clampSseRetry(0), 250);
  assert.equal(clampSseRetry((10 ** 12 - 1)), 30000);
  assert.equal(parseSSE("retry: 0\ndata: {}\n\n")[0].retry, 250);
  assert.equal(parseSSE("retry: " + "999999" + "999999\ndata: {}\n\n")[0].retry, 30000);
  assert.equal(parseSSE("retry: 10abc\ndata: {}\n\n")[0].retry, null);
  // Live: retry: 0 must not tight-loop reconnects.
  const { client, calls } = clientWith(() =>
    sseResponse(["retry: 0\ndata: {}\n\n"]));
  const sub = client.subscribe("grahak", () => {}, { maxReconnects: 50 });
  await new Promise((resolve) => setTimeout(resolve, 700));
  sub.close();
  await sub.done;
  assert.ok(calls.length >= 2 && calls.length <= 5,
    `reconnects in 700ms: ${calls.length}`);
});

test("M5: timeout bounds the response body, not just headers", async () => {
  const slowBody = () => new Response(new ReadableStream({
    start(controller) {
      const enc = new TextEncoder();
      controller.enqueue(enc.encode('{"ok":true,"data":'));
      setTimeout(() => {
        try {
          controller.enqueue(enc.encode("{}}"));
          controller.close();
        } catch { /* reader cancelled by timeout */ }
      }, 400);
    },
  }), { status: 200, headers: { "content-type": "application/json" } });
  const a = clientWith(slowBody, { timeoutMs: 50 });
  const started = Date.now();
  await assert.rejects(a.client.health(),
    (e) => e instanceof TimeoutError && e.code === "timeout");
  assert.ok(Date.now() - started < 300, "body drip must time out near 50ms");

  const b = clientWith(slowBody, { timeoutMs: 50 });
  await assert.rejects(b.client.files.download("f1"), TimeoutError);
});

test("M5: SSE timeout bounds connect/headers; stream then long-lived", async () => {
  const hanging = (call) => new Promise((_, reject) => {
    call.init.signal.addEventListener("abort",
      () => reject(Object.assign(new Error("aborted"),
        { name: "AbortError" })));
  });
  const a = clientWith(hanging, { timeoutMs: 50 });
  const subA = a.client.subscribe("grahak", () => {}, { reconnect: false });
  await assert.rejects(subA.done, TimeoutError);

  const slowStream = () => new Response(new ReadableStream({
    start(controller) {
      const enc = new TextEncoder();
      controller.enqueue(enc.encode('id: 1\ndata: {"id":1}\n\n'));
      setTimeout(() => { try { controller.close(); } catch {} }, 250);
    },
  }), { status: 200, headers: { "content-type": "text/event-stream" } });
  const b = clientWith(slowStream, { timeoutMs: 50 });
  const seen = [];
  const started = Date.now();
  const subB = b.client.subscribe("grahak", (ev) => seen.push(ev),
    { reconnect: false });
  await assert.rejects(subB.done, NetworkError); // ended, not timed out
  assert.equal(seen.length, 1);
  assert.ok(Date.now() - started >= 200, "stream outlived connect timeout");
});

test("M6: response body cap (JSON, error, download, export, declared)", async () => {
  const big = "x".repeat(200);
  const a = clientWith(() => ok({ blob: big }), { maxResponseBytes: 64 });
  await assert.rejects(a.client.health(),
    (e) => e instanceof ProtocolError && e.code === "response_too_large");

  const b = clientWith(() => err(500,
    { code: "internal", message_en: big }), { maxResponseBytes: 64 });
  await assert.rejects(b.client.health(),
    (e) => e instanceof ProtocolError && e.code === "response_too_large");

  const c = clientWith(() => new Response(new Uint8Array(200),
    { status: 200 }), { maxResponseBytes: 64 });
  await assert.rejects(c.client.files.download("f1"), ProtocolError);

  const d = clientWith(() => new Response(big, { status: 200 }),
    { maxResponseBytes: 64 });
  await assert.rejects(d.client.exportCsv("grahak"), ProtocolError);

  const e = clientWith(() => new Response("{}", { status: 200, headers: {
    "content-type": "application/json", "content-length": "99999",
  } }), { maxResponseBytes: 64 });
  await assert.rejects(e.client.health(), ProtocolError);

  // Per-request override raises the cap for one call.
  const f = clientWith(() => ok({ blob: big }), { maxResponseBytes: 64 });
  const data = await f.client.health({ maxResponseBytes: 4096 });
  assert.equal(data.blob.length, 200);
});

test("M6: SSE line/event cap; many small events still pass", async () => {
  const parser = new SSEParser({ maxEventBytes: 64 });
  assert.throws(() => parser.push(`data: ${"x".repeat(200)}\n\n`),
    (e) => e instanceof ProtocolError && e.code === "sse_event_too_large");

  const cumulative = new SSEParser({ maxEventBytes: 64 });
  assert.throws(() => cumulative.push(
    `data: ${"x".repeat(40)}\ndata: ${"y".repeat(40)}\n\n`),
    ProtocolError);

  // Total text past the cap is fine when each event is small.
  const many = Array.from({ length: 50 }, (_, i) => `data: {"i":${i}}\n\n`)
    .join("");
  assert.equal(parseSSE(many, { maxEventBytes: 64 }).length, 50);

  const { client, calls } = clientWith(() =>
    sseResponse([`data: ${"x".repeat(5000)}\n\n`]),
    { maxSseEventBytes: 1024 });
  const sub = client.subscribe("grahak", () => {}, { reconnect: true });
  await assert.rejects(sub.done,
    (e) => e instanceof ProtocolError && e.code === "sse_event_too_large");
  assert.equal(calls.length, 1); // protocol error: no reconnect storm
});

// ------------------------------------------------- Audit4 Lows L1-L12

test("L3: MFA challenge non-enumerable, JSON serialisation redacted", async () => {
  const { client } = clientWith(mfaHandler);
  const e = await client.login("mfa@example.in", "lamba-password")
    .then(() => null, (err) => err);
  assert.ok(e instanceof MfaRequiredError);
  assert.equal(e.challengeToken, "challenge-xyz"); // direct access works
  assert.ok(!Object.keys(e).includes("challengeToken"));
  assert.ok(!JSON.stringify(e).includes("challenge-xyz"));
  assert.equal(JSON.parse(JSON.stringify(e)).challengeToken, "[redacted]");
  assert.equal(e.toJSON().expiresAt, 1893456000);
});

test("L4: server error details dropped, never exposed", async () => {
  const { client } = clientWith(() => err(500, {
    code: "internal", message_en: "boom",
    details: { sql: "SELECT secret", secret: "shh" + "-value" },
  }));
  await assert.rejects(client.me(), (e) => {
    assert.equal(e.details, null);
    assert.ok(!JSON.stringify(e).includes("shh-value"));
    return true;
  });
});

test("L5: failed setup clears stale auth, sends no old cookie/CSRF", async () => {
  const { client, calls } = clientWith((call) =>
    call.url.endsWith("/auth/login")
      ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" }, 200,
           { "set-cookie": "gb_session=tok-1; HttpOnly; Path=/" })
      : err(409, { code: "already_setup", message_en: "already set up" }));
  await client.login("a@example.com", "password-" + "1234");
  assert.equal(client.token, "tok-1");
  await assert.rejects(
    client.setup("b@example.com", "password-" + "5678", "setup-tok"));
  assert.equal(client.token, null);
  assert.equal(client.user, null);
  const setupCall = calls.at(-1);
  assert.equal(setupCall.headers.Cookie, undefined);
  assert.equal(setupCall.headers["X-CSRF-Token"], undefined);
});

test("L6: opts body/query/rawBody ignored; own body/query win", async () => {
  const { client, calls } = clientWith(() => ok({ user: { id: "u1" }, rows: [], total: 0 }));
  await client.login("a@example.com", "password-" + "1234",
    { body: { email: "evil@example.com", password: "x" },
      query: { admin: "1" }, rawBody: "junk" });
  assert.deepEqual(JSON.parse(calls[0].body),
    { email: "a@example.com", password: "pass" + "word-1234" });
  assert.ok(!calls[0].url.includes("admin"));
  await client.table("grahak").list(
    { limit: 5, body: { x: 1 }, query: { limit: 999 } });
  assert.equal(new URL(calls[1].url).searchParams.get("limit"), "5");
  assert.equal(calls[1].body, undefined);
  await client.table("grahak").create({ name: "Ram" },
    { body: { name: "Evil" } });
  const createCall = calls.find((c) => c.method === "POST"
    && c.url.endsWith("/rows"));
  assert.deepEqual(JSON.parse(createCall.body), { name: "Ram" });
});

test("L6: Authorization/Cookie/X-CSRF-Token refused in extra headers", async () => {
  for (const headers of [{ Authorization: "Bearer x" },
                         { cookie: "gb_session=evil" },
                         { "X-CSRF-Token": "evil" }]) {
    assert.throws(
      () => new GharBaseClient({ baseUrl: BASE, fetch: async () => ok({}), headers }),
      ValidationError);
  }
  const { client, calls } = clientWith(() => ok({ user: { id: "u1" } }));
  await assert.rejects(client.login("a@example.com", "password-" + "1234",
    { headers: { Cookie: "gb_session=injected" } }), ValidationError);
  assert.equal(calls.length, 0); // refused before any request
  // Harmless custom headers still work, per-call and constructor.
  await client.me({ headers: { "X-Trace": "t-1" } });
  assert.equal(calls[0].headers["X-Trace"], "t-1");
  const b = clientWith(() => ok({ user: null }),
    { headers: { "X-App": "dukaan" } });
  await b.client.me();
  assert.equal(b.calls[0].headers["X-App"], "dukaan");
});

test("L2: apiKey only on explicit table routes, not unknown sub-routes", async () => {
  const { client, calls } = clientWith(() => ok({}), { apiKey: "key-1" });
  const sent = [];
  for (const path of [
    "/api/v1/tables", "/api/v1/tables/grahak",
    "/api/v1/tables/grahak/permissions",
    "/api/v1/tables/grahak/rows", "/api/v1/tables/grahak/rows/5",
    "/api/v1/tables/grahak/reference-options/name",
    "/api/v1/tables/grahak/import", "/api/v1/tables/grahak/import/preview",
    "/api/v1/tables/grahak/export.csv",
    "/api/v1/tables/grahak/unknown", "/api/v1/tablesx",
    "/api/v1/webhooks", "/api/v1/files", "/api/v1/events",
    "/api/v1/auth/me", "/api/v1/health",
  ]) {
    await client._request("GET", path);
    sent.push([path, calls.at(-1).headers.Authorization]);
  }
  for (const [path, auth] of sent.slice(0, 9)) {
    assert.equal(auth, "Bearer key-" + "1", path);
  }
  for (const [path, auth] of sent.slice(9)) {
    assert.equal(auth, undefined, path);
  }
});

test("L7: listAll raises on repeating cursor instead of looping", async () => {
  const { client, calls } = clientWith(() =>
    ok({ rows: [{ id: 1 }], total: 999, next_cursor: "SAME" }));
  const ids = [];
  await assert.rejects(async () => {
    for await (const row of client.table("grahak").listAll({ pageSize: 1 })) {
      ids.push(row.id);
    }
  }, (e) => e instanceof ProtocolError && e.code === "repeating_cursor");
  assert.ok(calls.length <= 3, `calls=${calls.length}`);
});

test("L8: Content-Disposition filename sanitised to basename", async () => {
  const dl = clientWith(() => new Response(new Uint8Array([1]), {
    status: 200,
    headers: { "content-disposition":
      'attachment; filename="../../x.csv"' } }));
  assert.equal((await dl.client.files.download("f1")).filename, "x.csv");
  const dl2 = clientWith(() => new Response(new Uint8Array([1]), {
    status: 200,
    headers: { "content-disposition":
      "attachment; filename*=UTF-8''..%2F..%2Fy%5Cz.csv" } }));
  assert.equal((await dl2.client.files.download("f1")).filename, "z.csv");
  const dl3 = clientWith(() => new Response(new Uint8Array([1]), {
    status: 200,
    headers: { "content-disposition": 'attachment; filename="../.."' } }));
  assert.equal((await dl3.client.files.download("f1")).filename, null);
});

test("L12: setToken rejects semicolon/whitespace injection", () => {
  const { client } = clientWith(() => ok({}));
  client.setToken("tok-good_1.2");
  assert.equal(client.token, "tok-good_1.2");
  for (const bad of ["a; evil=1", "a b", "a\r\nX: y", 42]) {
    assert.throws(() => client.setToken(bad), ValidationError);
    assert.equal(client.token, "tok-good_1.2"); // unchanged
  }
  client.setToken(null);
  assert.equal(client.token, null);
  assert.throws(() => new GharBaseClient(
    { baseUrl: BASE, fetch: async () => ok({}), token: "a;" + "evil=1" }),
    ValidationError);
});

test("L1/L12: searchHi column validated; NaN filter rejected", async () => {
  const { client, calls } = clientWith(() => ok({ rows: [], total: 0 }));
  await assert.rejects(client.searchHi("grahak", "a:b", "kitab"),
    ValidationError);
  assert.throws(() => encodeFilters([["balance", "gte", NaN]]),
    ValidationError);
  assert.throws(() => encodeFilters([["id", "in", [1, Infinity]]]),
    ValidationError);
  assert.equal(calls.length, 0);
});


// ------------------------------------------------ Audit10 L7/L8 (Task 339)

test("Audit10 L7: listAll stops at maxPages on ever-fresh cursors", async () => {
  let n = 0;
  const { client, calls } = clientWith(() => {
    n += 1;
    return ok({ rows: [{ id: n }], total: 999999, next_cursor: `c${n}` });
  });
  const ids = [];
  await assert.rejects(async () => {
    for await (const row of client.table("grahak")
        .listAll({ pageSize: 1, maxPages: 3 })) ids.push(row.id);
  }, (e) => e instanceof ProtocolError && e.code === "max_pages_exceeded");
  assert.deepEqual(ids, [1, 2, 3]);
  assert.equal(calls.length, 3);
});

test("Audit10 L7: listAll default bound is 10000 pages", async () => {
  assert.equal(DEFAULT_MAX_PAGES, 10_000);
  let n = 0;
  const { client, calls } = clientWith(() => {
    n += 1;
    return ok({ rows: [{ id: n }], total: 999999, next_cursor: `c${n}` });
  });
  let seen = 0;
  await assert.rejects(async () => {
    for await (const row of client.table("grahak").listAll({ pageSize: 1 })) {
      seen += 1;
      assert.equal(row.id, seen);
    }
  }, (e) => e instanceof ProtocolError && e.code === "max_pages_exceeded");
  assert.equal(seen, 10_000);
  assert.equal(calls.length, 10_000);
});

test("Audit10 L7: maxPages null is the explicit unbounded opt-out", async () => {
  let n = 0;
  const { client, calls } = clientWith(() => {
    n += 1;
    return ok({ rows: [{ id: n }], total: 5,
      next_cursor: n < 5 ? `c${n}` : null });
  });
  const ids = [];
  for await (const row of client.table("grahak")
      .listAll({ pageSize: 1, maxPages: null })) ids.push(row.id);
  assert.deepEqual(ids, [1, 2, 3, 4, 5]);
  assert.equal(calls.length, 5);
  // Ending exactly at the bound is completion, not an error.
  let m = 0;
  const exact = clientWith(() => {
    m += 1;
    return ok({ rows: [{ id: m }], total: 2,
      next_cursor: m < 2 ? `c${m}` : null });
  });
  const exactIds = [];
  for await (const row of exact.client.table("grahak")
      .listAll({ pageSize: 1, maxPages: 2 })) exactIds.push(row.id);
  assert.deepEqual(exactIds, [1, 2]);
});

test("Audit10 L7: invalid maxPages rejected before any request", async () => {
  const { client, calls } = clientWith(() =>
    ok({ rows: [], total: 0, next_cursor: null }));
  for (const bad of [0, -1, 1.5, "3", NaN, Infinity, true]) {
    await assert.rejects(async () => {
      for await (const row of client.table("grahak")
          .listAll({ maxPages: bad })) assert.fail(`row ${row}`);
    }, ValidationError, String(bad));
  }
  assert.equal(calls.length, 0);
});

test("Audit10 L8: upload over default 10 MiB refused, nothing sent", async () => {
  assert.equal(DEFAULT_MAX_UPLOAD_BYTES, 10 * 1024 * 1024);
  const { client, calls } = clientWith(() => ok({ file: { id: "f" } }, 201));
  const tooBig = (e) => e instanceof ValidationError
    && e.code === "upload_too_large";
  await assert.rejects(client.files.upload(
    new Uint8Array(DEFAULT_MAX_UPLOAD_BYTES + 1), { filename: "big.txt" }),
    tooBig);
  await assert.rejects(client.files.upload(
    new ArrayBuffer(DEFAULT_MAX_UPLOAD_BYTES + 1), { filename: "big.txt" }),
    tooBig);
  await assert.rejects(client.files.upload(
    new Blob([new Uint8Array(DEFAULT_MAX_UPLOAD_BYTES + 1)]),
    { filename: "big.txt" }), tooBig);
  assert.equal(calls.length, 0);
});

test("Audit10 L8: Blob size checked before arrayBuffer() is read", async () => {
  const { client, calls } = clientWith(() => ok({ file: { id: "f" } }, 201));
  let read = false;
  const lyingBlob = {
    size: DEFAULT_MAX_UPLOAD_BYTES + 1, type: "text/plain",
    arrayBuffer: async () => { read = true; return new ArrayBuffer(1); },
  };
  await assert.rejects(client.files.upload(
    { blob: lyingBlob, name: "big.txt" }),
    (e) => e instanceof ValidationError && e.code === "upload_too_large");
  assert.equal(read, false);
  assert.equal(calls.length, 0);
  // A Blob whose size lies small still cannot slip past after reading.
  const sneakyBlob = {
    size: 1, type: "text/plain",
    arrayBuffer: async () => new ArrayBuffer(10),
  };
  await assert.rejects(client.files.upload(
    { blob: sneakyBlob, name: "note.txt" }, { maxUploadBytes: 5 }),
    (e) => e instanceof ValidationError && e.code === "upload_too_large");
  assert.equal(calls.length, 0);
});

test("Audit10 L8: constructor + per-call maxUploadBytes honoured", async () => {
  const handler = (call) => call.url.endsWith("/auth/me")
    ? ok({ user: { id: "u1" }, csrf_token: "csrf-1" })
    : ok({ file: { id: "f9" } }, 201);
  const { client, calls } = clientWith(handler, { maxUploadBytes: 4 });
  await assert.rejects(client.files.upload(
    new Uint8Array(5), { filename: "note.txt" }), ValidationError);
  assert.equal(calls.length, 0);
  // Per-call override raises the cap; exactly-at-cap is allowed.
  const rec = await client.files.upload(new Uint8Array(5),
    { filename: "note.txt", maxUploadBytes: 5 });
  assert.equal(rec.id, "f9");
  // Per-call cap also flows through importCsvFile's upload step.
  await assert.rejects(client.importCsvFile("grahak",
    new Uint8Array(6), { maxUploadBytes: 5 }), ValidationError);
  // Invalid caps are refused, not treated as unbounded.
  assert.throws(() => new GharBaseClient(
    { baseUrl: BASE, fetch: async () => ok({}), maxUploadBytes: 0 }),
    ValidationError);
  await assert.rejects(client.files.upload(new Uint8Array(1),
    { filename: "note.txt", maxUploadBytes: null }), ValidationError);
});
