import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");

test("PostgreSQL reference schema stores direct contact identifiers as ciphertext", () => {
  for (const column of ["name_cipher", "contact_cipher", "client_name_cipher", "client_phone_cipher", "email_cipher"]) {
    assert.match(schema, new RegExp("\\b" + column + "\\b"));
  }
  assert.doesNotMatch(schema, /client_phone_normalized\\s+text/i);
  assert.doesNotMatch(schema, /client_name\\s+text/i);
});

test("lead schema covers every server workflow status", () => {
  for (const status of ["submitted", "duplicate_check", "approved", "duplicate", "rejected", "needs_info", "transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"]) {
    assert.match(schema, new RegExp("'" + status + "'"));
  }
});

test("schema includes session revocation and append-only event records", () => {
  assert.match(schema, /create table if not exists auth_sessions/i);
  assert.match(schema, /revoked_at timestamptz/i);
  assert.match(schema, /create table if not exists lead_status_events/i);
  assert.match(schema, /create table if not exists audit_log/i);
});
