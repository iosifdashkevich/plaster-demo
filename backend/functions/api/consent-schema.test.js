import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration=await readFile(new URL("../../migrations/20261212_client_electronic_consent_registry.sql",import.meta.url),"utf8");
const timestampGuard=await readFile(new URL("../../migrations/20261212_consent_revocation_timestamp_guard.sql",import.meta.url),"utf8");
const legalApprovalGate=await readFile(new URL("../../migrations/20261212_consent_templates_legal_approval_gate.sql",import.meta.url),"utf8");
const draftTemplates=await readFile(new URL("../../migrations/20261212_consent_templates_draft_v2.sql",import.meta.url),"utf8");
const singleActiveCompanyConsent=await readFile(new URL("../../migrations/20261212_single_active_company_transfer_consent.sql",import.meta.url),"utf8");
const repositorySource=await readFile(new URL("./postgres-repository.js",import.meta.url),"utf8");

test("electronic consent migration stores hashed one-time requests and exact text evidence",()=>{
 for(const token of [
  "create table if not exists consent_text_versions",
  "create table if not exists consent_requests",
  "token_hash char(64) not null unique",
  "template_sha256 char(64) not null",
  "create table if not exists consent_records",
  "text_snapshot_cipher text not null",
  "text_sha256 char(64) not null",
  "create table if not exists consent_events",
  "create table if not exists consent_revocation_credentials",
  "CONSENT_REVOCATION_CREDENTIAL_IMMUTABLE",
  "CONSENT_REVOCATION_REQUIRES_REVOKED_RECORD",
  "CONSENT_REQUEST_IDENTITY_IMMUTABLE",
  "CONSENT_RECORD_IMMUTABLE",
  "CONSENT_EVENT_APPEND_ONLY",
  "CONSENT_REVOCATION_EVENT_REQUIRED",
  "client_one_time_link",
  "link_possession"
 ])assert.ok(migration.includes(token), "migration missing "+token);
 assert.match(migration,/before update or delete on consent_events/i);
 assert.match(migration,/consent_events_record_type_unique_idx/i);
 assert.match(migration,/before update or delete on consent_records/i);
 assert.match(migration,/before update or delete on consent_requests/i);
 assert.match(migration,/before update or delete on consent_text_versions/i);
 assert.match(migration,/before update or delete on consent_revocation_credentials/i);
 assert.doesNotMatch(migration,/text_snapshot\s+text not null/i);
 assert.match(timestampGuard,/revoked_at\s*>=\s*granted_at/i);
 assert.match(timestampGuard,/validate constraint consent_records_revoked_at_not_before_granted_at_check/i);
});

test("consent purposes are distinct and company transfer is recipient-bound",()=>{
 assert.match(migration,/purpose in \('client_processing','company_transfer'\)/);
 assert.match(migration,/company_id uuid references companies/);
 assert.match(migration,/company_snapshot jsonb/);
 assert.match(migration,/purpose='client_processing' and partner_id is not null/);
 assert.match(migration,/purpose='company_transfer' and partner_id is null and lead_id is not null and company_id is not null/);
 assert.match(migration,/text_version text not null/);
 assert.match(migration,/sha256_hex char\(64\)/);
 assert.match(migration,/digest\(convert_to\(/);
});

test("unapproved consent drafts are inactive and the follow-up gate deactivates previously seeded versions",()=>{
 assert.match(migration,/client-processing-v1/);
 assert.match(migration,/company-transfer-v1/);
 assert.equal(migration.split("'hex'),false)").length-1,2,"both draft consent templates must be seeded inactive");
 assert.match(legalApprovalGate,/set active=false/i);
 assert.match(legalApprovalGate,/client-processing-v1/);
 assert.match(legalApprovalGate,/company-transfer-v1/);
});

test("new release consent templates match supported fields and remain inactive drafts",()=>{
 assert.match(draftTemplates,/client-processing-draft-2026-12-12/);
 assert.match(draftTemplates,/company-transfer-draft-2026-12-12/);
 assert.equal((draftTemplates.match(/\$client\$/g)||[]).length,4);
 assert.equal((draftTemplates.match(/\$company\$/g)||[]).length,4);
 assert.match(draftTemplates,/{{COMPANY_NAME}}/);
 assert.match(draftTemplates,/{{COMPANY_INN}}/);
 assert.match(draftTemplates,/{{COMPANY_ADDRESS}}/);
 assert.match(draftTemplates,/{{COMPANY_PRIVACY_URL}}/);
 assert.match(draftTemplates,/{{LEAD_CITY}}/);
 assert.match(draftTemplates,/{{LEAD_OBJECT_TYPE}}/);
 assert.match(draftTemplates,/{{LEAD_SERVICE}}/);
 assert.doesNotMatch(draftTemplates,/{{COMPANY_OGRN}}|{{COMPANY_PRIVACY_CONTACT}}/);
 assert.match(draftTemplates,/email, ранее сохранённый в исходной заявке/);
 assert.match(draftTemplates,/false\s*\)/);
});

test("consent preview, issuance and confirmation serialize against template deactivation",()=>{
 assert.ok(repositorySource.includes("where purpose=$1 and active=true limit 1 for share"));
 assert.match(repositorySource,/r\.expires_at>now\(\) and t\.active=true/);
 assert.match(repositorySource,/t\.version=r\.text_version and t\.active=true/);
 assert.match(repositorySource,/for update of r for share of t/i);
 assert.equal((repositorySource.match(/purpose='client_processing' and status='active' limit 1 for share/g)||[]).length,4,
   "request issuance, confirmation, assignment and document upload must serialize against consent revocation");
});

test("only one active company-transfer consent can exist per lead and recipient",()=>{
 assert.match(singleActiveCompanyConsent,/group by lead_id,company_id\s+having count\(\*\)>1/i);
 assert.match(singleActiveCompanyConsent,/CONSENT_DUPLICATE_ACTIVE_COMPANY_TRANSFER/);
 assert.match(singleActiveCompanyConsent,/create unique index if not exists consent_records_one_active_company_transfer_idx/i);
 assert.match(singleActiveCompanyConsent,/where purpose='company_transfer' and status='active'/i);
 assert.ok(repositorySource.includes("companyConsentAlreadyActive"));
 assert.match(repositorySource,/select 1 from consent_records where lead_id=\$1 and purpose='company_transfer' and company_id=\$2 and status='active' limit 1 for share/);
});
