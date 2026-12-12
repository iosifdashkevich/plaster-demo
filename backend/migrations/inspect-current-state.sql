-- OBEKTIKA PostgreSQL migration-state inventory (READ ONLY).
-- Safe to run in the connected database console: read-only SELECTs plus one DO block
-- that emits a NOTICE count; no DDL, DML, business-row updates, or row locks occur.
--
-- IMPORTANT:
--   1. The repository currently has no authoritative migration ledger.
--   2. These markers show whether expected schema objects/definitions exist now.
--   3. A present marker does not prove which script created it; a later migration may
--      replace a function/constraint. Compare this output with the migration files.
--   4. Do not execute migrations based only on this report. Take a verified backup
--      and review the exact current schema and data before any approved rollout.

with checks(migration, marker, present) as (
  select 'migration-ledger', 'public.schema_migrations table',
         to_regclass('public.schema_migrations') is not null
  union all
  select 'migration-ledger', 'public.migration_history table',
         to_regclass('public.migration_history') is not null
  union all
  select '2026-12-08-commission-split', 'deal_commission_terms table',
         to_regclass('public.deal_commission_terms') is not null
  union all
  select '2026-12-08-commission-split', 'legacy commission_payments table retained',
         to_regclass('public.commission_payments') is not null
  union all
  select '20261209_commission_partner_1_3_admin_residual', 'partner commission range is constrained to 1–3 percent',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.deal_commission_terms') and conname='deal_commission_partner_range_check'
           and pg_get_constraintdef(oid) ilike '%partner_percent%' and pg_get_constraintdef(oid) ilike '%1%' and pg_get_constraintdef(oid) ilike '%3%')
  union all
  select '20261209_commission_partner_1_3_admin_residual', 'admin residual formula guard function exists',
         exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
           where n.nspname='public' and p.proname='enforce_commission_admin_residual')
  union all
  select '20261208_company_registry_profile', 'companies.representative_verification_status',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='companies' and column_name='representative_verification_status')
  union all
  select '20261208_partner_archive_status', 'partners_status_check contains archived',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.partners') and conname='partners_status_check' and pg_get_constraintdef(oid) ilike '%archived%')
  union all
  select '20261209_lead_contract_clearance', 'lead_contract_clearances table',
         to_regclass('public.lead_contract_clearances') is not null
  union all
  select '2026-12-09-admin-leads-commission-repair', 'company_deal_reports table',
         to_regclass('public.company_deal_reports') is not null
  union all
  select '2026-12-09-admin-leads-commission-repair', 'verified_payments table',
         to_regclass('public.verified_payments') is not null
  union all
  select '20261209_company_phone_client_email', 'companies.company_phone_cipher',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='companies' and column_name='company_phone_cipher')
  union all
  select '20261209_company_phone_client_email', 'leads.client_email_cipher',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='leads' and column_name='client_email_cipher')
  union all
  select '20261210_user_notifications', 'user_notifications table',
         to_regclass('public.user_notifications') is not null
  union all
  select '20261210_platform_remainder_commission', 'deal_commission_terms.platform_percent',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='deal_commission_terms' and column_name='platform_percent')
  union all
  select '20261211_document_registry_foundation', 'documents table',
         to_regclass('public.documents') is not null
  union all
  select '20261211_document_registry_foundation', 'document_versions table',
         to_regclass('public.document_versions') is not null
  union all
  select '20261211_document_registry_foundation', 'document_audit_events table',
         to_regclass('public.document_audit_events') is not null
  union all
  select '20261213_verified_payment_integrity_guard', 'verified_payment_integrity_guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='verified_payments' and t.tgname='verified_payment_integrity_guard' and not t.tgisinternal)
  union all
  select '20261214_account_email_identity', 'users.login_hash',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='users' and column_name='login_hash')
  union all
  select '20261214_account_email_identity', 'users.pending_email_hash',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='users' and column_name='pending_email_hash')
  union all
  select '20261214_account_email_identity', 'auth_email_tokens table',
         to_regclass('public.auth_email_tokens') is not null
  union all
  select '20261214_account_email_identity', 'transactional_email_outbox table',
         to_regclass('public.transactional_email_outbox') is not null
  union all
  select '20261214_api_rate_limits', 'api_rate_limits table',
         to_regclass('public.api_rate_limits') is not null
  union all
  select '20261215_lead_contract_amount_guard', 'lead_commission_contract_amount_guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='leads' and t.tgname='lead_commission_contract_amount_guard' and not t.tgisinternal)
  union all
  select '20261216_company_report_review_guard', 'company_deal_report_facts_immutable trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='company_deal_reports' and t.tgname='company_deal_report_facts_immutable' and not t.tgisinternal)
  union all
  select '20261217_partner_installment_sequence_guard', 'partner_installment_sequence_guard trigger (legacy history)',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='commission_payments' and t.tgname='partner_installment_sequence_guard' and not t.tgisinternal)
  union all
  select '20261218_document_publication_state', 'document_versions.published_storage_key',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='published_storage_key')
  union all
  select '20261218_document_upload_expiry', 'document_versions.upload_expires_at',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='upload_expires_at')
  union all
  select '20261219_commission_payout_integrity_guard', 'commission_payout_integrity_guard trigger (legacy history)',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='commission_payments' and t.tgname='commission_payout_integrity_guard' and not t.tgisinternal)
  union all
  select '20261220_document_manual_review_without_scanner', 'document_versions scan_status allows not_scanned',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.document_versions') and conname='document_versions_scan_status_check' and pg_get_constraintdef(oid) ilike '%not_scanned%')
  union all
  select '20261221_document_automatic_release_and_access_block', 'documents.access_blocked_at',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='documents' and column_name='access_blocked_at')
  union all
  select '20261221_document_automatic_release_and_access_block', 'documents.access_blocked_by',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='documents' and column_name='access_blocked_by')
  union all
  select '20261221_document_automatic_release_and_access_block', 'documents.access_block_note_cipher',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='documents' and column_name='access_block_note_cipher')
  union all
  select '20261221_document_automatic_release_and_access_block', 'audit action constraint includes automatic release and access block events',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.document_audit_events') and conname='document_audit_events_action_check'
           and pg_get_constraintdef(oid) ilike '%document.auto_released%'
           and pg_get_constraintdef(oid) ilike '%document.access_blocked%')
  union all
  select '20261222_document_quarantine_cleanup_retry', 'document_versions.quarantine_deleted_at',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='quarantine_deleted_at')
  union all
  select '20261225_partner_source_document_assignment', 'document identity guard permits only verified lead-company assignment',
         exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
           where n.nspname='public' and p.proname='protect_document_identity'
             and pg_get_functiondef(p.oid) ilike '%DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH%'
             and pg_get_functiondef(p.oid) ilike '%partner_source_material%')
  union all
  select '20261225_partner_source_document_assignment', 'audit action constraint includes assigned-company linkage',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.document_audit_events') and conname='document_audit_events_action_check'
           and pg_get_constraintdef(oid) ilike '%document.assigned_company_linked%')
  union all
  select '20261223_commission_payout_actual_date_guard', 'commission_payout_integrity_guard function references actual payout-date logic',
         exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='enforce_commission_payout_integrity' and pg_get_functiondef(p.oid) ilike '%COMMISSION_PAYMENT_DATE_IN_FUTURE%' and pg_get_functiondef(p.oid) ilike '%Europe/Moscow%')
  union all
  select '20261224_company_report_single_contract_base_guard', 'company_report_single_contract_base_guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='company_deal_reports' and t.tgname='company_report_single_contract_base_guard' and not t.tgisinternal)
  union all
  select '20261226_commission_terms_lock_after_company_report', 'commission terms lock function references new settlement ledgers',
         exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='protect_commission_terms_after_payment' and pg_get_functiondef(p.oid) ilike '%company_commission_receipts%' and pg_get_functiondef(p.oid) ilike '%partner_commission_distributions%')
  union all
  select '20261229_company_commission_settlement_ledgers', 'company_commission_receipts table',
         to_regclass('public.company_commission_receipts') is not null
  union all
  select '20261229_company_commission_settlement_ledgers', 'partner_commission_distributions table',
         to_regclass('public.partner_commission_distributions') is not null
  union all
  select '20261230_remove_customer_advance_commission_gate', 'customer_advance_required default is zero',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='deal_commission_terms' and column_name='customer_advance_required' and column_default in ('0','0::numeric'))
  union all
  select '20261230_remove_customer_advance_commission_gate', 'nonnegative customer_advance compatibility constraint',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.deal_commission_terms') and conname='deal_commission_terms_customer_advance_nonnegative')
  union all
  select '20261230_remove_customer_advance_commission_gate', 'obsolete 8-percent advance constraint absent',
         not exists(select 1 from pg_constraint where conrelid=to_regclass('public.deal_commission_terms') and conname='deal_commission_terms_min_advance_8pct')
  union all
  select '20261229_company_commission_settlement_ledgers', 'company receipt insert guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='company_commission_receipts' and t.tgname='company_commission_receipt_insert_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
            and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='guard_company_commission_receipt_insert')
            and pg_get_triggerdef(t.oid) ilike '%BEFORE INSERT%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_RECEIPT_COMPANY_MISMATCH' in pg_get_functiondef(fp.oid))>0) and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_RECEIPTS_EXCEED_POOL' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261229_company_commission_settlement_ledgers', 'partner distribution insert guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname='partner_commission_distributions' and t.tgname='partner_commission_distribution_insert_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
            and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='guard_partner_commission_distribution_insert')
            and pg_get_triggerdef(t.oid) ilike '%BEFORE INSERT%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT' in pg_get_functiondef(fp.oid))>0) and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261229_company_commission_settlement_ledgers', 'company_commission_receipt_immutable trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='company_commission_receipts' and t.tgname='company_commission_receipt_immutable' and not t.tgisinternal
             and t.tgenabled in ('O','A') and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='prevent_company_commission_ledger_mutation')
             and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE OR DELETE%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261229_company_commission_settlement_ledgers', 'partner_commission_distribution_immutable trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='partner_commission_distributions' and t.tgname='partner_commission_distribution_immutable' and not t.tgisinternal
             and t.tgenabled in ('O','A') and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='prevent_company_commission_ledger_mutation')
             and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE OR DELETE%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261229_company_commission_settlement_ledgers', 'company commission balance view',
         to_regclass('public.company_commission_balance_by_lead') is not null
  union all
  select '20261229_company_commission_settlement_ledgers', 'company receipt TRUNCATE guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='company_commission_receipts' and t.tgname='company_commission_receipt_no_truncate' and not t.tgisinternal and t.tgenabled in ('O','A')
            and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='prevent_company_commission_ledger_mutation')
            and pg_get_triggerdef(t.oid) ilike '%BEFORE TRUNCATE%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261229_company_commission_settlement_ledgers', 'partner distribution TRUNCATE guard trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='partner_commission_distributions' and t.tgname='partner_commission_distribution_no_truncate' and not t.tgisinternal and t.tgenabled in ('O','A')
            and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='prevent_company_commission_ledger_mutation')
            and pg_get_triggerdef(t.oid) ilike '%BEFORE TRUNCATE%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261231_commission_pool_5_8', 'approved total pool 5–8 percent constraint',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.deal_commission_terms') and conname='deal_commission_pool_percent_5_8_check' and pg_get_constraintdef(oid) ilike '%5%' and pg_get_constraintdef(oid) ilike '%8%')
  union all
  select '2026-12-08-approved-estimate-contract-base', 'approved estimate and canonical contract amount columns exist (data equality requires separate review)',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='leads' and column_name='contract_amount')
         and exists(select 1 from information_schema.columns where table_schema='public' and table_name='deal_commission_terms' and column_name='estimate_amount')
  union all
  select '20261210_customer_advance_minimum_8_percent', 'retired 8-percent customer-advance constraint is absent after final transition',
         not exists(select 1 from pg_constraint where conrelid=to_regclass('public.deal_commission_terms') and conname='deal_commission_terms_min_advance_8pct')
  union all
  select '20261212_commission_terms_lock_after_customer_payment', 'commission terms lock trigger exists (final function body is checked by later transition markers)',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='deal_commission_terms' and t.tgname='commission_terms_after_payment_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
            and t.tgfoid=(select p.oid from pg_proc p join pg_namespace pn on pn.oid=p.pronamespace where pn.nspname='public' and p.proname='protect_commission_terms_after_payment')
            and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE%' and exists(select 1 from pg_proc fp where fp.oid=t.tgfoid and position('COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT' in pg_get_functiondef(fp.oid))>0))
  union all
  select '20261212_client_electronic_consent_registry', 'consent registry tables exist',
         to_regclass('public.consent_text_versions') is not null
         and to_regclass('public.consent_requests') is not null
         and to_regclass('public.consent_records') is not null
         and to_regclass('public.consent_events') is not null
         and to_regclass('public.consent_revocation_credentials') is not null
  union all
  select '20261212_company_privacy_policy_url', 'companies.privacy_policy_url',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='companies' and column_name='privacy_policy_url')
  union all
  select '20261212_company_privacy_policy_url', 'HTTPS policy URL check constraint',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.companies') and conname='companies_privacy_policy_url_https_check')
  union all
  select '20261212_consent_revocation_timestamp_guard', 'consent revocation timestamp guard constraint',
         exists(select 1 from pg_constraint where conrelid=to_regclass('public.consent_records') and conname='consent_records_revoked_at_not_before_granted_at_check')
  union all
  select '20261212_consent_templates_draft_v2', 'consent template version schema supports text, hash and active state (draft rows require data-level review)',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='consent_text_versions' and column_name='text_content')
         and exists(select 1 from information_schema.columns where table_schema='public' and table_name='consent_text_versions' and column_name='sha256_hex')
         and exists(select 1 from information_schema.columns where table_schema='public' and table_name='consent_text_versions' and column_name='active')
  union all
  select '20261212_consent_templates_legal_approval_gate', 'consent template active-state schema exists; inactive status of legacy rows requires data-level review',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='consent_text_versions' and column_name='active')
  union all
  select '20261212_document_orphan_cleanup_queue', 'document_storage_cleanup_queue table',
         to_regclass('public.document_storage_cleanup_queue') is not null
  union all
  select '20261212_otp_client_consent_email_challenges', 'consent_email_otp_challenges table',
         to_regclass('public.consent_email_otp_challenges') is not null
  union all
  select '20261212_otp_client_consent_email_challenges', 'one active OTP challenge per request and purpose index',
         exists(select 1 from pg_indexes where schemaname='public' and indexname='consent_email_otp_one_active_challenge_idx')
  union all
  select '20261212_partner_application_consent_registry', 'partner application consent registry tables',
         to_regclass('public.partner_application_consent_text_versions') is not null
         and to_regclass('public.partner_application_consent_records') is not null
  union all
  select '20261212_partner_application_consent_registry', 'partner application consent immutable trigger',
         exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='public' and c.relname='partner_application_consent_records' and t.tgname='partner_application_consent_immutable_guard' and not t.tgisinternal)
  union all
  select '20261212_partner_application_consent_receipt_nonce', 'partner_application_consent_records.receipt_nonce',
         exists(select 1 from information_schema.columns where table_schema='public' and table_name='partner_application_consent_records' and column_name='receipt_nonce')
  union all
  select '20261212_partner_application_consent_receipt_nonce', 'single-use receipt nonce unique index',
         exists(select 1 from pg_indexes where schemaname='public' and indexname='partner_application_consent_receipt_nonce_uidx')
  union all
  select '20261212_single_active_company_transfer_consent', 'one active transfer consent per lead and recipient index',
         exists(select 1 from pg_indexes where schemaname='public' and indexname='consent_records_one_active_company_transfer_idx')
)
select migration, marker, present
from checks
order by migration, marker;

-- Count historical unscanned uploads that were automatically approved by the old policy.
-- This is a read-only release gate; it never changes review decisions or publication state.
do $unscanned_auto_approval_inventory$
declare
  affected_count bigint := 0;
begin
  if to_regclass('public.document_versions') is not null
     and exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='scan_status')
     and exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='review_status')
     and exists(select 1 from information_schema.columns where table_schema='public' and table_name='document_versions' and column_name='reviewed_by') then
    execute $count$select count(*) from public.document_versions
      where scan_status='not_scanned' and review_status='approved' and reviewed_by='system:auto_upload'$count$
      into affected_count;
  end if;
  raise notice 'OBEKTIKA_UNSCANNED_AUTO_APPROVED_DOCUMENTS=%', affected_count;
end;
$unscanned_auto_approval_inventory$;

-- Separate optional detail: list all public migration-like tables, if any.
select n.nspname as schema_name, c.relname as table_name
from pg_class c
join pg_namespace n on n.oid=c.relnamespace
where c.relkind='r' and n.nspname='public' and c.relname ilike '%migration%'
order by c.relname;

-- Detailed read-only metadata for migration reconciliation.
-- These result sets expose schema definitions only; they do not read business rows.
-- Compare the output with the migration DDL before deciding whether any migration
-- is missing. A matching object name alone does not prove equivalent definitions.

-- 1) Columns, types, nullability and defaults for tables touched by this release.
select table_name, ordinal_position, column_name, data_type, udt_name,
       is_nullable, column_default
from information_schema.columns
where table_schema = 'public'
  and table_name in (
    'users', 'partner_applications', 'partners', 'companies', 'leads',
    'deal_commission_terms', 'lead_contract_clearances', 'company_deal_reports',
    'verified_payments', 'commission_payments', 'company_commission_receipts',
    'partner_commission_distributions', 'documents', 'document_versions',
    'document_audit_events', 'auth_email_tokens', 'transactional_email_outbox',
    'user_notifications', 'api_rate_limits'
  )
order by table_name, ordinal_position;

-- 2) Exact primary, foreign-key, unique and check constraint definitions.
select n.nspname as schema_name, t.relname as table_name, c.conname,
       c.contype, c.convalidated, pg_get_constraintdef(c.oid, true) as definition
from pg_constraint c
join pg_class t on t.oid = c.conrelid
join pg_namespace n on n.oid = t.relnamespace
where n.nspname = 'public'
  and t.relname in (
    'users', 'partner_applications', 'partners', 'companies', 'leads',
    'deal_commission_terms', 'lead_contract_clearances', 'company_deal_reports',
    'verified_payments', 'commission_payments', 'company_commission_receipts',
    'partner_commission_distributions', 'documents', 'document_versions',
    'document_audit_events', 'auth_email_tokens', 'transactional_email_outbox',
    'user_notifications', 'api_rate_limits'
  )
order by t.relname, c.contype, c.conname;

-- 3) User-defined triggers and their exact trigger definitions.
select n.nspname as schema_name, t.relname as table_name, g.tgname,
       p.proname as function_name, pg_get_triggerdef(g.oid, true) as definition
from pg_trigger g
join pg_class t on t.oid = g.tgrelid
join pg_namespace n on n.oid = t.relnamespace
join pg_proc p on p.oid = g.tgfoid
where n.nspname = 'public'
  and not g.tgisinternal
  and t.relname in (
    'partners', 'companies', 'leads', 'deal_commission_terms',
    'company_deal_reports', 'verified_payments', 'commission_payments',
    'company_commission_receipts', 'partner_commission_distributions',
    'documents', 'document_versions', 'document_audit_events'
  )
order by t.relname, g.tgname;

-- 4) Index definitions for the same release-owned tables.
select schemaname, tablename, indexname, indexdef
from pg_indexes
where schemaname = 'public'
  and tablename in (
    'users', 'partner_applications', 'partners', 'companies', 'leads',
    'deal_commission_terms', 'lead_contract_clearances', 'company_deal_reports',
    'verified_payments', 'commission_payments', 'company_commission_receipts',
    'partner_commission_distributions', 'documents', 'document_versions',
    'document_audit_events', 'auth_email_tokens', 'transactional_email_outbox',
    'user_notifications', 'api_rate_limits'
  )
order by tablename, indexname;

-- 5) Exact definitions of release-critical guard functions.
select n.nspname as schema_name, p.proname as function_name,
       pg_get_function_identity_arguments(p.oid) as arguments,
       pg_get_functiondef(p.oid) as definition
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.proname in (
    'enforce_commission_admin_residual',
    'protect_commission_terms_after_payment',
    'guard_company_commission_receipt_insert',
    'guard_partner_commission_distribution_insert',
    'prevent_company_commission_ledger_mutation',
    'protect_document_identity'
  )
order by p.proname;
