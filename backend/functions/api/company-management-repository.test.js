import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRepository } from "./postgres-repository.js";

function makeRepository(companyRow = { company_id: "company-1", status: "active" }) {
  const queries = [];
  const client = {
    query: async (sql, params = []) => {
      queries.push({ sql: String(sql).replace(/\\s+/g, " ").trim(), params });
      if (String(sql).includes("select company_id,status from companies")) {
        return { rowCount: companyRow ? 1 : 0, rows: companyRow ? [companyRow] : [] };
      }
      return { rowCount: 1, rows: [] };
    },
    release() {}
  };
  const pool = { connect: async () => client, query: async () => ({ rows: [] }) };
  const security = { encrypt: value => value, decrypt: value => value };
  return { repository: createPostgresRepository({ pool, security }), queries };
}

test("archiving company disables its account, invalidates sessions and audits the change", async () => {
  const { repository, queries } = makeRepository();
  const result = await repository.setCompanyStatus({ companyId: "company-1", status: "paused", actorSubject: "admin-1", updatedAt: "2026-12-08T12:00:00.000Z" });
  assert.equal(result.status, "paused");
  assert.ok(queries.some(q => q.sql.includes("update companies set status=$1")));
  const accountUpdate = queries.find(q => q.sql.includes("update users set active=$1"));
  assert.deepEqual(accountUpdate.params, [false, "company-1"]);
  assert.ok(accountUpdate.sql.includes("token_version=token_version+1"));
  assert.ok(queries.some(q => q.params.includes("company.archived")));
});

test("restoring company re-enables its account and invalidates previous sessions", async () => {
  const { repository, queries } = makeRepository({ company_id: "company-1", status: "paused" });
  const result = await repository.setCompanyStatus({ companyId: "company-1", status: "active", actorSubject: "admin-1", updatedAt: "2026-12-08T12:00:00.000Z" });
  assert.equal(result.status, "active");
  assert.deepEqual(queries.find(q => q.sql.includes("update users set active=$1")).params, [true, "company-1"]);
  assert.ok(queries.some(q => q.params.includes("company.restored")));
});

test("company status accepts only active or paused", async () => {
  const { repository } = makeRepository();
  await assert.rejects(() => repository.setCompanyStatus({ companyId: "company-1", status: "deleted", actorSubject: "admin-1", updatedAt: "now" }), /INVALID_COMPANY_STATUS/);
});
