import test from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "./handler.js";

const origin = "https://iosifdashkevich.github.io";
const companyId = "09356e0d-a778-49e4-8678-5c987941f1a3";
const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
const event = (method, path, body = {}) => ({
  httpMethod: method, path, headers: { origin }, body: JSON.stringify(body)
});

test("admin can archive a company through DELETE without physical deletion", async () => {
  const calls = [];
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x, setCompanyStatus: async value => {
    calls.push(value); return { companyId: value.companyId, status: value.status };
  }};
  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => ({ userId: "admin-1" }) } });
  const response = await handler(event("DELETE", "/admin/companies/" + companyId));
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body), { companyId, status: "paused", archived: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].status, "paused");
  assert.equal(calls[0].actorSubject, "admin-1");
});

test("company archive requires administrator authentication", async () => {
  let called = false;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x, setCompanyStatus: async () => { called = true; } };
  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => null } });
  const response = await handler(event("DELETE", "/admin/companies/" + companyId));
  assert.equal(response.statusCode, 401);
  assert.equal(called, false);
});

test("admin can restore an archived company", async () => {
  let saved;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x, setCompanyStatus: async value => {
    saved = value; return { companyId: value.companyId, status: value.status };
  }};
  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => ({ userId: "admin-1" }) } });
  const response = await handler(event("PATCH", "/admin/companies/" + companyId + "/status", { status: "active" }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body), { companyId, status: "active", restored: true });
  assert.equal(saved.status, "active");
});

test("company restore rejects unsupported status", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x, setCompanyStatus: async () => { throw new Error("must not be called"); } };
  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => ({ userId: "admin-1" }) } });
  const response = await handler(event("PATCH", "/admin/companies/" + companyId + "/status", { status: "deleted" }));
  assert.equal(response.statusCode, 400);
  assert.equal(JSON.parse(response.body).error, "INVALID_COMPANY_STATUS");
});
