import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");

test("PostgreSQL reference schema stores direct contact identifiers as ciphertext", () => {
  for (const column of ["name_cipher", "contact_cipher", "client_name_cipher", "client_phone_cipher", "email_cipher"]) {
    assert.match(schema, new RegExp("\\b" + column + "\\b"));
  }
  assert.doesNotMatch(schema, /client_phone_normalized\s+text/i);
  assert.doesNotMatch(schema, /client_name\s+text/i);
});

test("lead schema covers every server workflow status", () => {
  for (const status of ["submitted", "duplicate_check", "approved", "duplicate", "rejected", "needs_info", "transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"]) {
    assert.match(schema, new RegExp("'" + status + "'"));
  }
});

test("commission platform share is derived from pool and partner rate", () => {
  assert.match(schema, /platform_percent numeric\(5,2\) generated always as \(total_pool_percent - partner_percent\) stored/i);
  assert.ok(schema.includes("round(admin_amount,2)=round(estimate_amount*total_pool_percent/100,2)-round(estimate_amount*partner_percent/100,2)"));
  assert.doesNotMatch(schema, /admin_percent numeric\(5,2\) not null check \(admin_percent between 3 and 5\)/i);
});



test("commission terms lock after a company submits financial facts", async () => {
  const migration = await readFile(new URL("../../migrations/20261226_commission_terms_lock_after_company_report.sql", import.meta.url), "utf8");
  for (const source of [schema,migration]) {
    assert.match(source,/protect_commission_terms_after_payment/i);
    assert.match(source,/from company_deal_reports[\\s\\S]*estimate_amount is not null or contract_amount is not null or coalesce\\(payment_amount,0\\)>0/i);
    assert.match(source,/COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/);
  }
});
test("reference schema mirrors the final PostgreSQL commission payout integrity guard", async () => {
  const initialMigration = await readFile(new URL("../../migrations/20261219_commission_payout_integrity_guard.sql", import.meta.url), "utf8");
  const actualDateMigration = await readFile(new URL("../../migrations/20261223_commission_payout_actual_date_guard.sql", import.meta.url), "utf8");
  for (const token of [
    "create or replace function enforce_commission_payout_integrity()",
    "COMMISSION_PAYMENT_REFERENCE_REQUIRED",
    "COMMISSION_PAYMENT_PARTNER_MISMATCH",
    "COMMISSION_PAYMENT_TRIGGER_NOT_MET",
    "PARTNER_FIRST_INSTALLMENT_REQUIRED",
    "COMMISSION_PAYMENT_AMOUNT_MISMATCH"
  ]) {
    assert.ok(schema.includes(token), "reference schema must include " + token);
    assert.ok(initialMigration.includes(token), "commission migration must include " + token);
  }
  assert.match(schema, /create trigger commission_payout_integrity_guard\s+before insert on commission_payments/i);
  assert.match(initialMigration, /create trigger commission_payout_integrity_guard\s+before insert on commission_payments/i);
  assert.ok(schema.includes("new.payment_date > v_today_moscow"));
  assert.ok(actualDateMigration.includes("new.payment_date > v_today_moscow"));
  assert.ok(!schema.includes("new.payment_date < v_today_moscow"));
});

test("schema includes session revocation and append-only event records", () => {
  assert.match(schema, /create table if not exists auth_sessions/i);
  assert.match(schema, /revoked_at timestamptz/i);
  assert.match(schema, /create table if not exists lead_status_events/i);
  assert.match(schema, /create table if not exists audit_log/i);
});

test("notifications are user-scoped and separate from client PII and ledger events", () => {
  assert.match(schema, /create table if not exists user_notifications/i);
  assert.match(schema, /recipient_user_id uuid not null references users\(user_id\)/i);
  assert.match(schema, /recipient_role text not null check \(recipient_role in \('admin','partner','company'\)\)/i);
  assert.match(schema, /where read_at is null/i);
  assert.match(schema, /dedupe_key text unique/i);
  assert.doesNotMatch(schema.slice(schema.indexOf("create table if not exists user_notifications"), schema.indexOf("create table if not exists audit_log")), /client_phone|client_name|contact_cipher|email_cipher/i);
});

test("platform remainder migration preserves paid history and preflights only unpaid rows", async () => {
  const migration = await readFile(new URL("../../migrations/20261210_platform_remainder_commission.sql", import.meta.url), "utf8");
  assert.ok(migration.includes("add column if not exists platform_percent"));
  assert.ok(migration.includes("generated always as (total_pool_percent - partner_percent) stored"));
  assert.ok(migration.includes("PLATFORM_REMAINDER_MIGRATION_REQUIRES_RECONCILIATION"));
  assert.ok(migration.includes("not exists (select 1 from public.commission_payments p where p.lead_id=t.lead_id)"));
  assert.ok(migration.includes("admin_percent drop not null"));
  assert.ok(migration.includes("add constraint deal_commission_platform_percent_range"));
  assert.doesNotMatch(migration, /add constraint deal_commission_(?:platform|partner|pool)_.*amount_match/i);
  assert.equal(migration.includes("update public.deal_commission_terms"), false);
});

test("notifications migration is role-scoped and stores no client contact data", async () => {
  const migration = await readFile(new URL("../../migrations/20261210_user_notifications.sql", import.meta.url), "utf8");
  assert.ok(migration.includes("create table if not exists user_notifications"));
  assert.ok(migration.includes("recipient_user_id uuid not null references users(user_id) on delete cascade"));
  assert.ok(migration.includes("recipient_role text not null check"));
  assert.ok(migration.includes("'admin','partner','company'"));
  assert.ok(migration.includes("dedupe_key text unique"));
  assert.ok(migration.includes("where read_at is null"));
  assert.doesNotMatch(migration, /client_phone|client_name|contact_cipher|email_cipher/i);
});


test("automatic document release migration adds auditable admin access blocks without public storage",async()=>{
 const migration=await readFile(new URL("../../migrations/20261221_document_automatic_release_and_access_block.sql",import.meta.url),"utf8");
 assert.match(migration,/add column if not exists access_blocked_at timestamptz/i);
 assert.match(migration,/add column if not exists access_blocked_by text/i);
 assert.match(migration,/document\.auto_released/);
 assert.match(migration,/document\.auto_rejected/);
 assert.match(migration,/document\.access_blocked/);
 assert.match(migration,/document\.access_unblocked/);
 assert.doesNotMatch(migration,/public_url|public_read|signed_url/i);
 assert.match(schema,/access_blocked_at timestamptz/i);
 assert.match(schema,/document\.auto_released/);
 assert.match(schema,/document\.access_blocked/);
});

test("account schema separates login identifier from verified recovery email", async () => {
  assert.match(schema, /login_hash text not null unique/i);
  assert.match(schema, /login_cipher text not null/i);
  assert.match(schema, /email_hash text unique/i);
  assert.match(schema, /email_verified_at timestamptz/i);
  assert.match(schema, /pending_email_hash text unique/i);
  assert.match(schema, /pending_email_cipher text/i);
  assert.match(schema, /phone_cipher text/i);
  assert.match(schema, /create table if not exists auth_email_tokens/i);
  assert.match(schema, /create table if not exists transactional_email_outbox/i);
  const migration = await readFile(new URL("../../migrations/20261214_account_email_identity.sql", import.meta.url), "utf8");
  assert.match(migration, /add column if not exists pending_email_hash/i);
  assert.match(migration, /users_pending_email_hash_unique_idx/i);
});


test("document registry schema keeps file objects private and audit history append-only", async () => {
  const migration = await readFile(new URL("../../migrations/20261211_document_registry_foundation.sql", import.meta.url), "utf8");
  for (const token of [
    "create table if not exists documents",
    "create table if not exists document_versions",
    "storage_key text not null unique",
    "sha256_hex char(64)",
    "DOCUMENT_VERSION_CONTENT_IMMUTABLE",
    "DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN",
    "create table if not exists document_audit_events",
    "DOCUMENT_AUDIT_APPEND_ONLY"
  ]) assert.ok(migration.includes(token), "document migration must include " + token);
  assert.match(schema, /create table if not exists documents/i);
  assert.match(schema, /create table if not exists document_versions/i);
  assert.match(schema, /create table if not exists document_audit_events/i);
  assert.doesNotMatch(migration, /public_url|public_read|signed_url/i);
  assert.match(migration, /sha256_hex char\(64\) check \(sha256_hex is null or sha256_hex ~/i);
  assert.match(migration, /upload_status not in \('uploaded','quarantined','available'\) or sha256_hex is not null/i);
  assert.match(migration, /DOCUMENT_VERSION_DIGEST_IMMUTABLE/);
  assert.match(migration, /DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID/);
  assert.doesNotMatch(migration, /sha256_hex char\(64\) not null/i);
});



test("partner source documents become company-visible only after their lead is assigned", async () => {
  const migration = await readFile(new URL("../../migrations/20261225_partner_source_document_assignment.sql", import.meta.url), "utf8");
  for (const token of [
    "document.assigned_company_linked",
    "old.category <> 'partner_source_material'",
    "old.audience <> 'assigned_parties_and_admin'",
    "DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH"
  ]) assert.ok(migration.includes(token), "assignment migration must include " + token);
  assert.match(schema, /document\.assigned_company_linked/);
  assert.match(schema, /DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH/);
  assert.match(migration, /update documents d[\s\S]*d\.audience='assigned_parties_and_admin'[\s\S]*l\.company_id is not null/i);
});

test("company reports enforce one canonical estimate and main-contract amount", async () => {
  const migration = await readFile(new URL("../../migrations/20261224_company_report_single_contract_base_guard.sql", import.meta.url), "utf8");
  for (const source of [schema, migration]) {
    assert.match(source, /enforce_company_report_single_contract_base/i);
    assert.match(source, /COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED/);
    assert.match(source, /COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT/);
    assert.match(source, /before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount/i);
  }
});
