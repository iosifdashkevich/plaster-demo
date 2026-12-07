import test from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "./handler.js";

const origin = "https://iosifdashkevich.github.io";
const event = (method, path, body = {}, headers = {}) => ({
  httpMethod: method, path, headers: { origin, ...headers }, body: JSON.stringify(body)
});

test("health reports unconfigured until persistence is connected", async () => {
  const res = await createHandler()({ httpMethod: "GET", path: "/health", headers: { origin } });
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).status, "not_configured");
});

test("rejects foreign browser origins", async () => {
  const res = await createHandler({ repository: { ready: true } })({
    httpMethod: "POST", path: "/partner-applications", headers: { origin: "https://evil.example" }, body: "{}"
  });
  assert.equal(res.statusCode, 403);
});

test("does not accept real data while storage is disconnected", async () => {
  const res = await createHandler()({
    ...event("POST", "/partner-applications", { name: "Test", contact: "+79991234567", city: "Moscow", role: "agent", consent: true, consentVersion: "v1" })
  });
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).error, "SERVICE_NOT_CONFIGURED");
});

test("valid application is stored only through injected repository", async () => {
  let saved;
  const repository = { ready: true, insertApplication: async value => (saved = value), insertLead: async value => value };
  const security = { encrypt: value => "enc:" + value, contactHash: value => "hmac:" + value, hashOpaque: value => "token-hash:" + value };
  const res = await createHandler({ repository, security })(
    event("POST", "/partner-applications", { name: "Test User", contact: "+79991234567", city: "Moscow", role: "agent", consent: true, consentVersion: "v1" })
  );
  assert.equal(res.statusCode, 201);
  assert.equal(saved.status, "pending_review");
  assert.equal(saved.consentVersion, "v1");
  assert.equal(saved.nameCipher, "enc:Test User");
  assert.equal(saved.contactCipher, "enc:+79991234567");
  assert.equal(saved.name, undefined);
});

test("partner lead requires active authenticated partner", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  const res = await createHandler({ repository, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x }, auth: { requirePartner: async () => null } })(
    event("POST", "/partner-leads", { clientName: "Client", clientPhone: "+79991234567", consent: true, consentVersion: "v1" })
  );
  assert.equal(res.statusCode, 401);
});

test("login endpoint delegates authentication and returns a session", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  let attempted;
  const auth = { login: async (identifier, password) => {
    attempted = { identifier, password };
    return { token: "opaque-token", expiresAt: "2030-01-01T00:00:00.000Z", user: { role: "admin" } };
  } };
  const security = { encrypt: x => "enc:" + x, contactHash: x => "hash:" + x, hashOpaque: x => "opaque:" + x };
  const res = await createHandler({ repository, auth, security })(
    event("POST", "/auth/login", { email: "admin@example.com", password: "A-strong-password" })
  );
  assert.equal(res.statusCode, 200);
  assert.equal(JSON.parse(res.body).token, "opaque-token");
  assert.equal(attempted.identifier, "admin@example.com");
});

test("login endpoint returns generic invalid credentials", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  const res = await createHandler({
    repository, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x }, auth: { login: async () => null }
  })(event("POST", "/auth/login", { email: "unknown@example.com", password: "wrong" }));
  assert.equal(res.statusCode, 401);
  assert.equal(JSON.parse(res.body).error, "INVALID_CREDENTIALS");
});
