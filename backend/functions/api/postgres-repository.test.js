import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRepository } from "./postgres-repository.js";

function fakePool(script) {
  const calls = [];
  const client = {
    async query(sql, params = []) {
      calls.push({ sql: String(sql).trim(), params });
      return script(String(sql).trim(), params, calls);
    },
    release() {}
  };
  return {
    calls,
    async connect() { return client; },
    async query(sql, params) {
      calls.push({ sql: String(sql).trim(), params });
      return script(String(sql).trim(), params, calls);
    }
  };
}
const security = { decrypt: value => "plain:" + value, encrypt: value => "enc:" + value };

test("repository refuses missing dependencies", () => {
  assert.throws(() => createPostgresRepository({}), /REPOSITORY_DEPENDENCIES_REQUIRED/);
});

test("reviewLead reads persisted prior status under lock and records matching event", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select status from leads")) return { rowCount: 1, rows: [{ status: "submitted" }] };
    if (sql.startsWith("update leads")) return { rowCount: 1, rows: [{ lead_id: "lead-1", status: "duplicate_check" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.reviewLead("lead-1", {
    status: "duplicate_check", note: "Check duplicate", reviewerSubject: "admin-1",
    reviewedAt: "2026-12-08T00:00:00.000Z", allowedPreviousStatuses: ["submitted"]
  });
  assert.deepEqual(result, { leadId: "lead-1", previousStatus: "submitted", status: "duplicate_check" });
  const event = pool.calls.find(call => call.sql.startsWith("insert into lead_status_events"));
  assert.equal(event.params[1], "submitted");
  assert.equal(event.params[2], "duplicate_check");
  assert.ok(pool.calls.some(call => call.sql === "COMMIT"));
});

test("reviewLead returns conflict when persisted status is not allowed", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select status from leads")) return { rowCount: 1, rows: [{ status: "approved" }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.reviewLead("lead-1", {
    status: "duplicate_check", note: "", reviewerSubject: "admin-1",
    reviewedAt: "2026-12-08T00:00:00.000Z", allowedPreviousStatuses: ["submitted"]
  });
  assert.deepEqual(result, { conflict: true, currentStatus: "approved" });
  assert.equal(pool.calls.some(call => call.sql.startsWith("update leads")), false);
});
