import test from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "./handler.js";

const origin = "https://iosifdashkevich.github.io";
const companyId = "09356e0d-a778-49e4-8678-5c987941f1a3";
const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
const event = (method, path, body = {}) => ({
  httpMethod: method, path, headers: { origin }, body: JSON.stringify(body)
});

test("company report history is scoped to the authenticated company", async () => {
  const calls = [];
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getCompanyProfile: async () => ({ status: "active", representativeVerificationStatus: "verified" }),
    listCompanyDealReports: async (scope, options) => {
      calls.push({ scope, options });
      return { items: [{ reportId: "report-1", reviewStatus: "pending_review" }], total: 1 };
    }
  };
  const handler = createHandler({ repository, security, auth: { requireRole: async () => ({ companyId, status: "active", role: "company" }) } });
  const response = await handler({ ...event("GET", "/company/reports"), queryStringParameters: { limit: "10", offset: "5" } });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body), { reports: [{ reportId: "report-1", reviewStatus: "pending_review" }], total: 1, limit: 10, offset: 5 });
  assert.deepEqual(calls, [{ scope: companyId, options: { limit: 10, offset: 5 } }]);
});

test("company report history requires an active company session", async () => {
  let called = false;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    listCompanyDealReports: async () => { called = true; return { items: [], total: 0 }; }
  };
  const handler = createHandler({ repository, security, auth: { requireRole: async () => null } });
  const response = await handler(event("GET", "/company/reports"));
  assert.equal(response.statusCode, 401);
  assert.equal(JSON.parse(response.body).error, "COMPANY_AUTH_REQUIRED");
  assert.equal(called, false);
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


test("unverified company representatives cannot read or mutate client deal data through any company route", async () => {
  for (const verificationStatus of ["unverified", "pending", "rejected"]) {
    const repositoryCalls = [];
    const repository = {
      ready: true,
      insertApplication: async x => x,
      insertLead: async x => x,
      getCompanyProfile: async () => ({ status: "active", representativeVerificationStatus: verificationStatus }),
      listCompanyLeadEvents: async (...args) => { repositoryCalls.push(["events", ...args]); return []; },
      listCompanyLeads: async (...args) => { repositoryCalls.push(["leads", ...args]); return { items: [], total: 0 }; },
      listCompanyDealReports: async (...args) => { repositoryCalls.push(["reports", ...args]); return { items: [], total: 0 }; },
      insertCompanyDealReport: async (...args) => { repositoryCalls.push(["insertReport", ...args]); return {}; },
      updateCompanyLead: async (...args) => { repositoryCalls.push(["updateLead", ...args]); return {}; }
    };
    const handler = createHandler({
      repository, security,
      auth: { requireRole: async () => ({ companyId, status: "active", role: "company", userId: "company-user" }) }
    });
    const requests = [
      event("GET", "/company/leads"),
      event("GET", "/company/reports"),
      event("GET", "/company/leads/" + companyId + "/events"),
      event("POST", "/company/leads/" + companyId + "/report", { note: "test" }),
      event("PATCH", "/company/leads/" + companyId, { status: "in_progress" })
    ];
    for (const request of requests) {
      const response = await handler(request);
      assert.equal(response.statusCode, 403, verificationStatus + " must be denied for " + request.httpMethod + " " + request.path);
      assert.equal(JSON.parse(response.body).error, "COMPANY_REPRESENTATIVE_NOT_VERIFIED");
    }
    assert.deepEqual(repositoryCalls, [], "no client/deal repository method may run before representative verification");
  }
});

test("pending company representative may still read only the company's own profile", async () => {
  let profileRead = 0;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    getCompanyProfile: async id => {
      profileRead += 1;
      assert.equal(id, companyId);
      return { companyId, name: "Company", status: "active", representativeVerificationStatus: "pending" };
    }
  };
  const handler = createHandler({
    repository, security,
    auth: { requireRole: async () => ({ companyId, status: "active", role: "company", userId: "company-user" }) }
  });
  const response = await handler(event("GET", "/company/profile"));
  assert.equal(response.statusCode, 200);
  assert.equal(JSON.parse(response.body).profile.representativeVerificationStatus, "pending");
  assert.equal(profileRead, 1);
});
