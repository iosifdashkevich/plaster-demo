import crypto from "node:crypto";
import { issuePartnerInvitation, activatePartnerInvitation } from "./partner-onboarding.js";

/**
 * PostgreSQL repository adapter.
 * Pass a pg-compatible Pool and the configured field encryption service.
 * This module does not create connections or read environment secrets itself.
 */
export function createPostgresRepository({ pool, security, clock = () => new Date() }) {
  if (!pool?.connect || !security?.decrypt || !security?.encrypt) throw new Error("REPOSITORY_DEPENDENCIES_REQUIRED");
  const ready = true;
  async function healthCheck() {
    try {
      const result = await pool.query(`select
        to_regclass('public.partner_applications') as applications,
        to_regclass('public.leads') as leads,
        to_regclass('public.users') as users,
        to_regclass('public.auth_sessions') as sessions,
        to_regclass('public.user_notifications') as notifications,
        to_regclass('public.api_rate_limits') as rate_limits`);
      const row = result.rows[0];
      return Boolean(row?.applications && row?.leads && row?.users && row?.sessions && row?.notifications && row?.rate_limits);
    } catch {
      return false;
    }
  }

  const decryptOrNull = value => value == null ? null : security.decrypt(value);
  const decodeCompanySnapshot = snapshot => {
    if(!snapshot)return null;
    const decoded={...snapshot};
    if(snapshot.lead){
      decoded.lead={
        city:decryptOrNull(snapshot.lead.cityCipher),
        objectType:decryptOrNull(snapshot.lead.objectTypeCipher),
        requestedService:decryptOrNull(snapshot.lead.requestedServiceCipher)
      };
    }
    return decoded;
  };
  const decryptForDisplay = value => {
    if (value == null) return { value: null, unavailable: false };
    try { return { value: security.decrypt(value), unavailable: false }; }
    catch { return { value: null, unavailable: true }; }
  };
  const iso = value => value instanceof Date ? value.toISOString() : value;
  // PostgreSQL DATE columns are parsed by node-postgres as Date objects at UTC midnight.
  // Keep calendar dates date-only in API projections; never serialize them as verbose Date strings.
  const dateOnly = value => {
    const normalized = iso(value);
    return typeof normalized === "string" && normalized.length >= 10 ? normalized.slice(0,10) : null;
  };
  // Monetary aggregation stays in integer kopeks; JS binary floating-point
  // must never accumulate across payment rows or commission installments.
  const toKopeks = value => {
    const amount = Number(value ?? 0);
    return Number.isFinite(amount) ? Math.round(amount * 100) : 0;
  };
  const fromKopeks = value => value / 100;
  const sumMoney = values => fromKopeks(values.reduce((sum, value) => sum + toKopeks(value), 0));
  const percentOfMoney = (amount, percent) => fromKopeks(Math.round(toKopeks(amount) * Number(percent) / 100));
  const halfMoney = amount => fromKopeks(Math.round(toKopeks(amount) * 50 / 100));
  const businessDate = value => {
    const parts = new Intl.DateTimeFormat("en-US", { timeZone: "Europe/Moscow", year: "numeric", month: "2-digit", day: "2-digit" })
      .formatToParts(new Date(value));
    const date = Object.fromEntries(parts.map(part => [part.type, part.value]));
    return `${date.year}-${date.month}-${date.day}`;
  };
  // Date fields represent calendar dates in Moscow, encoded at noon UTC to avoid
  // timezone drift. A future planned date must never unlock an actual payout early.
  const milestoneReached = value => {
    if (!value) return false;
    const date = iso(value);
    const day = typeof date === "string" ? date.slice(0, 10) : businessDate(date);
    return /^\d{4}-\d{2}-\d{2}$/.test(day) && day <= businessDate(clock());
  };

  async function withTransaction(fn) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); } catch {}
      throw error;
    } finally {
      client.release();
    }
  }

  async function commissionSettlementSchemaReady() {
    const result=await pool.query(`select
      to_regclass('public.company_commission_receipts') as receipts,
      to_regclass('public.partner_commission_distributions') as distributions,
      to_regclass('public.company_commission_balance_by_lead') as balance,
      exists(select 1 from pg_constraint
        where conrelid=to_regclass('public.deal_commission_terms')
          and conname='deal_commission_terms_customer_advance_nonnegative'
          and convalidated=true) as advance_gate_removed,
      exists(select 1 from pg_constraint
        where conrelid=to_regclass('public.deal_commission_terms')
          and conname='deal_commission_pool_percent_5_8_check'
          and convalidated=true) as approved_pool_policy_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='company_commission_receipts'
          and t.tgname='company_commission_receipt_insert_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='guard_company_commission_receipt_insert'
          and position('COMMISSION_RECEIPT_COMPANY_MISMATCH' in pg_get_functiondef(p.oid))>0
          and position('COMMISSION_RECEIPTS_EXCEED_POOL' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE INSERT%') as receipt_insert_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='partner_commission_distributions'
          and t.tgname='partner_commission_distribution_insert_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='guard_partner_commission_distribution_insert'
          and position('PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT' in pg_get_functiondef(p.oid))>0
          and position('PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE INSERT%') as distribution_insert_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='company_commission_receipts'
          and t.tgname='company_commission_receipt_immutable' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='prevent_company_commission_ledger_mutation'
          and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE OR DELETE%') as receipt_immutable_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='partner_commission_distributions'
          and t.tgname='partner_commission_distribution_immutable' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='prevent_company_commission_ledger_mutation'
          and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE OR DELETE%') as distribution_immutable_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='company_commission_receipts'
          and t.tgname='company_commission_receipt_no_truncate' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='prevent_company_commission_ledger_mutation'
          and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE TRUNCATE%') as receipt_truncate_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='partner_commission_distributions'
          and t.tgname='partner_commission_distribution_no_truncate' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='prevent_company_commission_ledger_mutation'
          and position('COMMISSION_LEDGER_IMMUTABLE' in pg_get_functiondef(p.oid))>0
          and pg_get_triggerdef(t.oid) ilike '%BEFORE TRUNCATE%') as distribution_truncate_guard_ready,
      exists(select 1 from pg_trigger t join pg_class c on c.oid=t.tgrelid
        join pg_namespace n on n.oid=c.relnamespace
        join pg_proc p on p.oid=t.tgfoid
        where n.nspname='public' and c.relname='deal_commission_terms'
          and t.tgname='commission_terms_after_payment_guard' and not t.tgisinternal and t.tgenabled in ('O','A')
          and p.proname='protect_commission_terms_after_payment' and pg_get_triggerdef(t.oid) ilike '%BEFORE UPDATE%')
      and exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
        where n.nspname='public' and p.proname='protect_commission_terms_after_payment'
          and position('company_commission_receipts' in pg_get_functiondef(p.oid))>0
          and position('partner_commission_distributions' in pg_get_functiondef(p.oid))>0
          and position('COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT' in pg_get_functiondef(p.oid))>0) as terms_lock_guard_ready`);
    const row=result.rows[0];
    return Boolean(row?.receipts&&row?.distributions&&row?.balance&&row?.advance_gate_removed&&
      row?.approved_pool_policy_ready&&row?.receipt_insert_guard_ready&&row?.distribution_insert_guard_ready&&
      row?.receipt_immutable_guard_ready&&row?.distribution_immutable_guard_ready&&
      row?.receipt_truncate_guard_ready&&row?.distribution_truncate_guard_ready&&row?.terms_lock_guard_ready);
  }

  async function getPartnerApplicationConsentTemplate() {
    const result=await pool.query(
      "select version,sha256_hex,text_content from partner_application_consent_text_versions where active=true limit 1"
    );
    if(!result.rowCount)return null;
    const row=result.rows[0];
    const sha=String(row.sha256_hex).trim();
    if(!/^[0-9a-f]{64}$/.test(sha) ||
       crypto.createHash("sha256").update(row.text_content,"utf8").digest("hex")!==sha)
      throw new Error("PARTNER_APPLICATION_CONSENT_TEMPLATE_INTEGRITY_FAILED");
    return {version:row.version,templateSha256:sha,textTemplate:row.text_content};
  }

  async function insertApplication(record) {
    return withTransaction(async client => {
      // Validate and lock the active, separately presented consent text before any application PII is written.
      const template=await client.query(
        "select version,sha256_hex,text_content from partner_application_consent_text_versions where version=$1 and active=true for share",
        [record.consentVersion]
      );
      if(!template.rowCount)return {consentTemplateUnavailable:true};
      const templateSha=String(template.rows[0].sha256_hex).trim();
      if(templateSha!==record.consentTemplateSha256 ||
         crypto.createHash("sha256").update(template.rows[0].text_content,"utf8").digest("hex")!==templateSha)
        return {consentTemplateMismatch:true};
      const expectedSnapshot=template.rows[0].text_content
        .replaceAll("{{SUBJECT_NAME}}",record.name)
        .replaceAll("{{SUBJECT_EMAIL}}",record.email);
      if(expectedSnapshot!==record.consentTextSnapshot ||
         crypto.createHash("sha256").update(expectedSnapshot,"utf8").digest("hex")!==record.consentTextSha256 ||
         !record.consentTextSnapshotCipher || record.consentCaptureMethod!=="server_signed_receipt" ||
         !/^[0-9a-f]{64}$/.test(record.consentReceiptNonce || ""))
        return {consentEvidenceInvalid:true};

      // A signed receipt is single-use even if the same email later submits a new application.
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))",
        ["partner-application-consent-receipt:" + record.consentReceiptNonce]);
      const usedReceipt=await client.query(
        "select 1 from partner_application_consent_records where receipt_nonce=$1 limit 1",
        [record.consentReceiptNonce]
      );
      if(usedReceipt.rowCount)return {consentReceiptConsumed:true};

      // Serialize email registration attempts and prevent a pending application from
      // colliding with an existing account's login or recovery address.
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [record.emailHash]);
      const account = await client.query(
        "select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [record.emailHash]
      );
      if (account.rowCount) return { conflict: true };
      const pending = await client.query(
        "select application_id from partner_applications where email_hash=$1 and status in ('pending_review','approved') limit 1",
        [record.emailHash]
      );
      if (pending.rowCount) return { conflict: true };
      const result = await client.query(
        `insert into partner_applications
         (application_id,name_cipher,contact_cipher,contact_hash,email_cipher,email_hash,city,role,company_cipher,comment_cipher,consent_at,consent_version,status,created_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         returning application_id`,
        [record.applicationId,record.nameCipher,record.contactCipher,record.contactHash,record.emailCipher,record.emailHash,
         record.city,record.role,record.companyCipher,record.commentCipher,record.consentAt,record.consentVersion,record.status,record.createdAt]
      );
      await client.query(
        `insert into partner_application_consent_records
         (application_id,text_version,template_sha256,text_sha256,text_snapshot_cipher,subject_email_hash,
          granted_at,capture_method,checkbox_checked,receipt_nonce,created_at)
         values($1,$2,$3,$4,$5,$6,$7,'server_signed_receipt',true,$8,$7)`,
        [result.rows[0].application_id,record.consentVersion,templateSha,record.consentTextSha256,
          record.consentTextSnapshotCipher,record.emailHash,record.consentAt,record.consentReceiptNonce]
      );
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'partner_application.consent_granted','partner_application',$2,$3::jsonb)",
        [record.emailHash,result.rows[0].application_id,JSON.stringify({
          consentVersion:record.consentVersion,templateSha256:templateSha,
          textSha256:record.consentTextSha256,captureMethod:"server_signed_receipt",grantedAt:record.consentAt
        })]
      );
      return { applicationId: result.rows[0].application_id };
    });
  }

  async function createConsentOtpChallenge(record) {
    if (typeof security.contactHash !== "function" ||
        !/^[0-9a-f]{64}$/.test(record.emailHash || "") ||
        !/^[0-9a-f]{64}$/.test(record.codeHash || "") ||
        !["client_processing","company_transfer"].includes(record.purpose))
      return { created:false };

    return withTransaction(async client => {
      const selected=await client.query(
        `select request_id,purpose,lead_id,company_id,expires_at,consumed_at
         from consent_requests where request_id=$1 for update`,
        [record.requestId]
      );
      if(!selected.rowCount)return {created:false};
      const request=selected.rows[0];
      if(request.purpose!==record.purpose || request.consumed_at ||
         new Date(request.expires_at).getTime()<=new Date(record.createdAt).getTime())
        return {created:false};

      if(record.purpose==="client_processing") {
        if(request.lead_id || request.company_id || record.leadId || record.companyId)
          return {created:false};
      } else {
        if(!request.lead_id || !request.company_id ||
           request.lead_id!==record.leadId || request.company_id!==record.companyId)
          return {created:false};
        const lead=await client.query(
          "select client_email_cipher,status,company_id from leads where lead_id=$1 for update",
          [request.lead_id]
        );
        if(!lead.rowCount || lead.rows[0].status!=="approved" || lead.rows[0].company_id)
          return {created:false};
        const storedEmail=decryptOrNull(lead.rows[0].client_email_cipher);
        if(!storedEmail || security.contactHash(storedEmail)!==record.emailHash)
          return {created:false};
        const baseConsent=await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='client_processing' and status='active' limit 1",
          [request.lead_id]
        );
        if(!baseConsent.rowCount)return {created:false};
      }

      const recent=await client.query(
        `select count(*)::int as total
         from consent_email_otp_challenges
         where request_id=$1 and purpose=$2 and created_at > $3::timestamptz - interval '1 hour'`,
        [record.requestId,record.purpose,record.createdAt]
      );
      const count=Number(recent.rows[0]?.total||0);
      if(count>=4)return {created:false,resendLimit:true};

      // Serialize quota checks across distinct consent requests for the same
      // keyed email; without this lock concurrent requests could exceed the cap.
      await client.query(
        "select pg_advisory_xact_lock(hashtextextended($1,0))",
        ["consent-otp-email:" + record.emailHash]
      );
      const emailRecent=await client.query(
        `select count(*)::int as total
         from consent_email_otp_challenges
         where email_hash=$1 and created_at > $2::timestamptz - interval '1 hour'`,
        [record.emailHash,record.createdAt]
      );
      if(Number(emailRecent.rows[0]?.total||0)>=5)
        return {created:false,emailRateLimited:true};

      await client.query(
        `update consent_email_otp_challenges
         set invalidated_at=$3
         where request_id=$1 and purpose=$2
           and consumed_at is null and invalidated_at is null`,
        [record.requestId,record.purpose,record.createdAt]
      );
      await client.query(
        `insert into consent_email_otp_challenges(
           challenge_id,request_id,purpose,lead_id,company_id,email_hash,code_hash,
           created_at,expires_at,attempts,resend_count)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9,0,$10)`,
        [record.challengeId,record.requestId,record.purpose,record.leadId||null,record.companyId||null,
          record.emailHash,record.codeHash,record.createdAt,record.expiresAt,count]
      );
      return {created:true};
    });
  }

  async function invalidateConsentOtpChallenge({ challengeId, invalidatedAt }) {
    const result=await pool.query(
      `update consent_email_otp_challenges
       set invalidated_at=$2
       where challenge_id=$1 and consumed_at is null and invalidated_at is null
       returning challenge_id`,
      [challengeId,invalidatedAt]
    );
    return {invalidated:result.rowCount===1};
  }

  async function createConsentRequest(record) {
    return withTransaction(async client => {
      const template = await client.query(
        "select version,sha256_hex from consent_text_versions where purpose=$1 and active=true limit 1 for share",
        [record.purpose]
      );
      if (!template.rowCount) return { templateMissing: true };
      if (record.purpose === "client_processing") {
        const partner = await client.query("select partner_id,status from partners where partner_id=$1 for share",[record.partnerId]);
        if (!partner.rowCount || partner.rows[0].status !== "active") return { partnerInactive: true };
      } else if (record.purpose === "company_transfer") {
        const lead = await client.query("select lead_id,status,company_id,client_email_cipher,city,object_type,requested_service from leads where lead_id=$1 for share",[record.leadId]);
        if (!lead.rowCount) return { leadNotFound: true };
        if (lead.rows[0].status !== "approved" || lead.rows[0].company_id) return { leadConflict: true };
        const clientEmail=decryptOrNull(lead.rows[0].client_email_cipher);
        if(typeof clientEmail!=="string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clientEmail.trim()))
          return { clientEmailMissing:true };
        if(!lead.rows[0].city || !lead.rows[0].object_type || !lead.rows[0].requested_service)
          return { leadDetailsMissing:true };
        const clientConsent = await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='client_processing' and status='active' limit 1 for share",
          [record.leadId]
        );
        if (!clientConsent.rowCount) return { clientConsentMissing: true };
        const existingCompanyConsent = await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='company_transfer' and company_id=$2 and status='active' limit 1 for share",
          [record.leadId,record.companyId]
        );
        if (existingCompanyConsent.rowCount) return { companyConsentAlreadyActive: true };
        const company = await client.query(
          "select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,privacy_policy_url,status,representative_verification_status from companies where company_id=$1 for share",
          [record.companyId]
        );
        if (!company.rowCount || company.rows[0].status !== "active") return { companyInactive: true };
        if (company.rows[0].representative_verification_status !== "verified") return { representativeUnverified: true };
        const contracts = await client.query("select 1 from lead_contract_clearances where lead_id=$1 and platform_contract_number<>'' and partner_contract_number<>'' and platform_contract_date is not null and partner_contract_date is not null",[record.leadId]);
        if (!contracts.rowCount) return { contractsMissing: true };
        const terms = await client.query("select 1 from deal_commission_terms where lead_id=$1 and company_id=$2",[record.leadId,record.companyId]);
        if (!terms.rowCount) return { commissionTermsMissing: true };
        const c = company.rows[0];
        const snapshot = {
          companyId:c.company_id,
          name:decryptOrNull(c.full_name_cipher)||decryptOrNull(c.name_cipher),
          inn:c.inn||"",
          address:decryptOrNull(c.legal_address_cipher)||"",
          privacyPolicyUrl:c.privacy_policy_url||"",
          lead:{
            cityCipher:security.encrypt(lead.rows[0].city),
            objectTypeCipher:security.encrypt(lead.rows[0].object_type),
            requestedServiceCipher:security.encrypt(lead.rows[0].requested_service)
          }
        };
        if (!snapshot.name || !snapshot.inn || !snapshot.address || !snapshot.privacyPolicyUrl) return { companyProfileIncomplete: true };
        record.companySnapshot = snapshot;
      } else return { invalidPurpose: true };

      await client.query(
        `insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,partner_id,lead_id,company_id,company_snapshot,created_by,created_at,expires_at)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)`,
        [record.requestId,record.tokenHash,record.purpose,template.rows[0].version,template.rows[0].sha256_hex,
          record.partnerId||null,record.leadId||null,record.companyId||null,
          record.companySnapshot?JSON.stringify(record.companySnapshot):null,record.actorSubject,record.createdAt,record.expiresAt]
      );
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'consent.request_created','consent_request',$2,$3::jsonb)",
        [record.actorSubject,record.requestId,JSON.stringify({purpose:record.purpose,partnerId:record.partnerId||null,leadId:record.leadId||null,companyId:record.companyId||null,expiresAt:record.expiresAt})]
      );
      return { requestId:record.requestId,purpose:record.purpose,version:template.rows[0].version,
        templateSha256:template.rows[0].sha256_hex,expiresAt:record.expiresAt,companySnapshot:record.companySnapshot||null };
    });
  }

  async function getConsentTransferOtpTarget(requestId) {
    const result=await pool.query(
      `select r.request_id,r.lead_id,r.company_id,l.client_email_cipher
       from consent_requests r
       join leads l on l.lead_id=r.lead_id
       join companies c on c.company_id=r.company_id and c.status='active'
         and c.representative_verification_status='verified'
         and c.privacy_policy_url=r.company_snapshot->>'privacyPolicyUrl'
       where r.request_id=$1 and r.purpose='company_transfer'
         and r.consumed_at is null and r.expires_at>now()
         and l.status='approved' and l.company_id is null
         and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id
           and cp.purpose='client_processing' and cp.status='active')
       limit 1`,
      [requestId]
    );
    if(!result.rowCount)return null;
    const email=decryptOrNull(result.rows[0].client_email_cipher);
    if(typeof email!=="string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()))return null;
    return {email:email.trim().toLowerCase(),leadId:result.rows[0].lead_id,companyId:result.rows[0].company_id};
  }

  async function getConsentRequest(tokenHash) {
    const result = await pool.query(
      `select r.request_id,r.purpose,r.text_version,r.template_sha256,r.partner_id,r.lead_id,r.company_id,
              r.company_snapshot,r.expires_at,r.consumed_at,t.text_content
       from consent_requests r
       join consent_text_versions t on t.purpose=r.purpose and t.version=r.text_version
       where r.token_hash=$1 and r.consumed_at is null and r.expires_at>now() and t.active=true
       limit 1`,
      [tokenHash]
    );
    if (!result.rowCount) return null;
    const row=result.rows[0];
    if (!row.text_content || crypto.createHash("sha256").update(row.text_content,"utf8").digest("hex")!==row.template_sha256.trim()) return null;
    const companySnapshot=decodeCompanySnapshot(row.company_snapshot);
    if(row.purpose==="company_transfer" &&
       (!companySnapshot?.lead?.city || !companySnapshot?.lead?.objectType || !companySnapshot?.lead?.requestedService))return null;
    return {
      requestId:row.request_id,purpose:row.purpose,version:row.text_version,templateSha256:row.template_sha256.trim(),
      partnerId:row.partner_id,leadId:row.lead_id,companyId:row.company_id,
      companySnapshot,expiresAt:iso(row.expires_at),textTemplate:row.text_content
    };
  }

  async function confirmConsentRequest(record) {
    return withTransaction(async client => {
      const selected=await client.query(
        `select r.*,t.text_content,t.sha256_hex as current_template_sha256,(r.expires_at>now()) as is_unexpired
         from consent_requests r
         join consent_text_versions t on t.purpose=r.purpose and t.version=r.text_version and t.active=true
         where r.token_hash=$1 for update of r for share of t`,
        [record.tokenHash]
      );
      if(!selected.rowCount)return {invalid:true};
      const request=selected.rows[0];
      if(request.consumed_at)return {consumed:true};
      if(request.is_unexpired!==true)return {expired:true};
      if(request.template_sha256.trim()!==request.current_template_sha256.trim() ||
         crypto.createHash("sha256").update(request.text_content,"utf8").digest("hex")!==request.current_template_sha256.trim() ||
         request.template_sha256.trim()!==record.templateSha256 ||
         request.text_version!==record.textVersion)return {templateChanged:true};
      if(!record.textSnapshot || crypto.createHash("sha256").update(record.textSnapshot,"utf8").digest("hex")!==record.textSha256 || !/^[0-9a-f]{64}$/.test(record.revocationTokenHash||""))return {textIntegrityError:true};
            // Both consent purposes require an OTP delivered to the email address already
      // bound to the subject. For company_transfer, never accept an address supplied
      // by the browser: retrieve it from the encrypted lead record under this transaction.
      let verificationMethod = "link_possession";
      let verifiedEmail = null;
      if (request.purpose === "client_processing") {
        verifiedEmail = decryptOrNull(record.clientEmailCipher);
        if (!request.partner_id || !verifiedEmail || !record.clientNameCipher || !record.clientPhoneCipher ||
            !record.phoneHash || !record.city || !record.objectType || !record.requestedService)
          return { intakeInvalid: true };
      } else if (request.purpose === "company_transfer") {
        if (!request.lead_id || !request.company_id || !record.clientName || !record.clientPhone)
          return { intakeInvalid: true };
        const target = await client.query(
          "select client_email_cipher from leads where lead_id=$1 and status='approved' and company_id is null for update",
          [request.lead_id]
        );
        if (!target.rowCount) return { leadConflict: true };
        verifiedEmail = decryptOrNull(target.rows[0].client_email_cipher);
      } else return { invalid: true };

      if (typeof verifiedEmail !== "string" ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(verifiedEmail.trim()) ||
          typeof record.otpCode !== "string" || !/^\d{6}$/.test(record.otpCode))
        return { identityVerificationRequired: true };

      const emailHash = security.contactHash(verifiedEmail.trim().toLowerCase());
      const challengeResult = await client.query(
        `select challenge_id,email_hash,code_hash,attempts,expires_at
         from consent_email_otp_challenges
         where request_id=$1 and purpose=$2
           and (($2='client_processing' and lead_id is null and company_id is null)
             or ($2='company_transfer' and lead_id=$3 and company_id=$4))
           and consumed_at is null and invalidated_at is null
         order by created_at desc limit 1 for update`,
        [request.request_id,request.purpose,request.lead_id,request.company_id]
      );
      if (!challengeResult.rowCount) return { identityVerificationRequired: true };
      const challenge = challengeResult.rows[0];
      if (String(challenge.email_hash).trim() !== emailHash)
        return { identityVerificationRequired: true };

      if (new Date(challenge.expires_at).getTime() <= new Date(record.grantedAt).getTime() ||
          Number(challenge.attempts) >= 5) {
        await client.query(
          `update consent_email_otp_challenges set invalidated_at=$2
           where challenge_id=$1 and consumed_at is null and invalidated_at is null`,
          [challenge.challenge_id, record.grantedAt]
        );
        return { identityVerificationRequired: true };
      }

      const expectedCodeHash = security.hashOpaque([
        "obektika", "client-consent-otp", "v1", challenge.challenge_id, request.purpose, record.otpCode
      ].join(":"));
      const storedCodeHash = String(challenge.code_hash).trim();
      const expectedBuffer = Buffer.from(expectedCodeHash, "hex");
      const storedBuffer = Buffer.from(storedCodeHash, "hex");
      const codeMatches = /^[0-9a-f]{64}$/.test(storedCodeHash) &&
        expectedBuffer.length === storedBuffer.length && crypto.timingSafeEqual(expectedBuffer, storedBuffer);
      if (!codeMatches) {
        await client.query(
          `update consent_email_otp_challenges
           set attempts=attempts+1,
               invalidated_at=case when attempts+1>=5 then $2 else invalidated_at end
           where challenge_id=$1 and consumed_at is null and invalidated_at is null`,
          [challenge.challenge_id, record.grantedAt]
        );
        return { otpInvalid: true };
      }

      const consumed = await client.query(
        `update consent_email_otp_challenges
         set consumed_at=$2
         where challenge_id=$1 and consumed_at is null and invalidated_at is null
           and expires_at>$2 and attempts<5
         returning challenge_id`,
        [challenge.challenge_id, record.grantedAt]
      );
      if (!consumed.rowCount) return { identityVerificationRequired: true };
      verificationMethod = "email_otp";

      let leadId=request.lead_id;
      let subjectNameCipher=null,subjectPhoneCipher=null,subjectEmailCipher=null,subjectPhoneHash=null;
      let companySnapshot=decodeCompanySnapshot(request.company_snapshot);
      if(request.purpose==="client_processing"){
        if(!request.partner_id || !record.clientNameCipher || !record.clientPhoneCipher || !record.phoneHash ||
           !record.city || !record.objectType || !record.requestedService)return {intakeInvalid:true};
        await client.query("select pg_advisory_xact_lock(hashtextextended($1,0))",[record.phoneHash]);
        const prior=await client.query(
          "select lead_id from leads where phone_hash=$1 and status not in ('rejected','duplicate','closed') order by created_at asc limit 1",
          [record.phoneHash]);
        const duplicateOf=prior.rows[0]?.lead_id||null;
        leadId=record.leadId;
        const initialStatus=duplicateOf?"duplicate_check":"submitted";
        const inserted=await client.query(
          `insert into leads(lead_id,partner_id,client_name_cipher,client_phone_cipher,client_email_cipher,phone_hash,city,object_type,requested_service,budget_amount,
             consent_at,consent_version,referral_token_hash,status,duplicate_of,created_at,updated_at)
           values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,null,$13,$14,$15,$15)
           returning lead_id,status`,
          [leadId,request.partner_id,record.clientNameCipher,record.clientPhoneCipher,record.clientEmailCipher||null,record.phoneHash,
           record.city,record.objectType,record.requestedService,record.budgetAmount||0,record.grantedAt,request.text_version,
           initialStatus,duplicateOf,record.grantedAt]);
        await client.query("insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at) values($1,null,$2,'client_consent_link',null,$3)",
          [leadId,initialStatus,record.grantedAt]);
        await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values('client_consent_link','lead.submitted','lead',$1,$2::jsonb)",
          [leadId,JSON.stringify({initialStatus,source:"client_consent_link",consentVersion:request.text_version})]);
        if(!duplicateOf){
          await client.query(`insert into user_notifications(recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
            select user_id,'admin','lead.submitted','Новая заявка','Клиент самостоятельно отправил заявку после подтверждения согласия.',
              'lead',$1::uuid,'/admin/leads','lead.submitted:'||$1::text||':'||user_id::text,$2
            from users where role='admin' and active=true on conflict(dedupe_key) do nothing`,[leadId,record.grantedAt]);
        }
        subjectNameCipher=record.clientNameCipher;subjectPhoneCipher=record.clientPhoneCipher;
        subjectEmailCipher=record.clientEmailCipher||null;subjectPhoneHash=record.phoneHash;
      } else if(request.purpose==="company_transfer"){
        if(!request.lead_id || !request.company_id || !record.clientName || !record.clientPhone)return {intakeInvalid:true};
        const lead=await client.query("select lead_id,client_name_cipher,client_phone_cipher,client_email_cipher,phone_hash,status,company_id,city,object_type,requested_service from leads where lead_id=$1 for update",[request.lead_id]);
        if(!lead.rowCount)return {leadNotFound:true};
        if(lead.rows[0].status!=="approved" || lead.rows[0].company_id)return {leadConflict:true};
        const clientConsent=await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='client_processing' and status='active' limit 1 for share",
          [request.lead_id]);
        if(!clientConsent.rowCount)return {clientConsentMissing:true};
        if(decryptOrNull(lead.rows[0].client_name_cipher)!==record.clientName || lead.rows[0].phone_hash!==record.phoneHash)return {subjectMismatch:true};
        subjectNameCipher=lead.rows[0].client_name_cipher;subjectPhoneCipher=lead.rows[0].client_phone_cipher;
        subjectEmailCipher=lead.rows[0].client_email_cipher||null;
        subjectPhoneHash=lead.rows[0].phone_hash;
        const company=await client.query(
          "select name_cipher,full_name_cipher,inn,legal_address_cipher,status,representative_verification_status from companies where company_id=$1 for share",
          [request.company_id]);
        if(!company.rowCount || company.rows[0].status!=="active")return {companyInactive:true};
        if(company.rows[0].representative_verification_status!=="verified")return {representativeUnverified:true};
        const currentCompany=company.rows[0];
        const currentName=decryptOrNull(currentCompany.full_name_cipher)||decryptOrNull(currentCompany.name_cipher);
        const currentAddress=decryptOrNull(currentCompany.legal_address_cipher)||"";
        if(!companySnapshot || companySnapshot.companyId!==request.company_id ||
           companySnapshot.name!==currentName || companySnapshot.inn!==currentCompany.inn ||
           companySnapshot.address!==currentAddress || companySnapshot.privacyPolicyUrl!==currentCompany.privacy_policy_url || !companySnapshot.privacyPolicyUrl) return {companyProfileChanged:true};
        if(!companySnapshot.lead || companySnapshot.lead.city!==lead.rows[0].city ||
           companySnapshot.lead.objectType!==lead.rows[0].object_type ||
           companySnapshot.lead.requestedService!==lead.rows[0].requested_service)
          return {leadDetailsChanged:true};
        // The lead row is already locked FOR UPDATE, so concurrent confirmations for
        // the same lead serialize before checking this recipient-specific active grant.
        const existingCompanyConsent=await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='company_transfer' and company_id=$2 and status='active' limit 1 for share",
          [request.lead_id,request.company_id]
        );
        if(existingCompanyConsent.rowCount){
          // Consume this now-redundant link so it cannot become a surprise re-consent
          // after the existing grant is later revoked.
          await client.query("update consent_requests set consumed_at=greatest($1,created_at) where request_id=$2",[record.grantedAt,request.request_id]);
          return {companyConsentAlreadyActive:true};
        }
        const revokedAfterRequest=await client.query(
          "select 1 from consent_records where lead_id=$1 and purpose='company_transfer' and company_id=$2 and status='revoked' and revoked_at >= $3 limit 1 for share",
          [request.lead_id,request.company_id,request.created_at]
        );
        if(revokedAfterRequest.rowCount){
          // A link issued before a later revocation must not restore the grant.
          await client.query("update consent_requests set consumed_at=greatest($1,created_at) where request_id=$2",[record.grantedAt,request.request_id]);
          return {consentRequestSuperseded:true};
        }
      } else return {invalid:true};

      const insertedConsent=await client.query(
        `insert into consent_records(consent_id,request_id,lead_id,purpose,company_id,company_snapshot,
           subject_name_cipher,subject_phone_cipher,subject_email_cipher,subject_phone_hash,text_version,template_sha256,text_sha256,text_snapshot_cipher,
           granted_at,capture_method,verification_method,status)
         values($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,$15,'client_one_time_link',$16,'active')
         returning consent_id`,
        [record.consentId,request.request_id,leadId,request.purpose,request.company_id||null,
         request.company_snapshot?JSON.stringify(request.company_snapshot):null,subjectNameCipher,subjectPhoneCipher,subjectEmailCipher,subjectPhoneHash,
         request.text_version,request.template_sha256.trim(),record.textSha256,record.textSnapshotCipher,record.grantedAt,verificationMethod]);
      await client.query("insert into consent_revocation_credentials(consent_id,token_hash,created_at) values($1,$2,$3)",
        [insertedConsent.rows[0].consent_id,record.revocationTokenHash,record.grantedAt]);
      await client.query("insert into consent_events(consent_id,actor_subject,event_type,details,created_at) values($1,'client_consent_link','consent.granted',$2::jsonb,$3)",
        [insertedConsent.rows[0].consent_id,JSON.stringify({purpose:request.purpose,companyId:request.company_id||null,requestId:request.request_id,verificationMethod}),record.grantedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values('client_consent_link','consent.granted','consent',$1,$2::jsonb)",
        [insertedConsent.rows[0].consent_id,JSON.stringify({leadId,purpose:request.purpose,companyId:request.company_id||null,textVersion:request.text_version,verificationMethod})]);
      await client.query("update consent_requests set consumed_at=greatest($1,created_at) where request_id=$2",[record.grantedAt,request.request_id]);
      return {consentId:insertedConsent.rows[0].consent_id,leadId,purpose:request.purpose,companyId:request.company_id||null,status:"active"};
    });
  }


  async function getConsentByRevocationToken(tokenHash) {
    const result = await pool.query(
      "select c.consent_id,c.lead_id,c.purpose,c.company_id,c.company_snapshot,c.text_version,c.template_sha256,c.text_sha256,c.text_snapshot_cipher,c.granted_at,c.capture_method,c.verification_method,c.status,c.revoked_at from consent_revocation_credentials r join consent_records c on c.consent_id=r.consent_id where r.token_hash=$1 limit 1",
      [tokenHash]
    );
    if (!result.rowCount) return null;
    const row=result.rows[0];
    const textSnapshot=decryptOrNull(row.text_snapshot_cipher);
    const textSha256=row.text_sha256.trim();
    const integrityError=typeof textSnapshot!=="string" ||
      crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex")!==textSha256;
    return {consentId:row.consent_id,leadId:row.lead_id,purpose:row.purpose,companyId:row.company_id,
      companySnapshot:decodeCompanySnapshot(row.company_snapshot),textVersion:row.text_version,templateSha256:row.template_sha256.trim(),
      textSha256,textSnapshot:integrityError?null:textSnapshot,integrityError,
      captureMethod:row.capture_method,verificationMethod:row.verification_method,
      grantedAt:iso(row.granted_at),status:row.status,revokedAt:iso(row.revoked_at)};
  }

  async function listLeadConsents(leadId) {
    const result=await pool.query(
      "select consent_id,lead_id,purpose,company_id,company_snapshot,text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method,status,revoked_at from consent_records where lead_id=$1 order by granted_at asc",
      [leadId]
    );
    return result.rows.map(row=>{
      const textSnapshot=decryptOrNull(row.text_snapshot_cipher);
      const textSha256=row.text_sha256.trim();
      const integrityError=typeof textSnapshot!=="string" ||
        crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex")!==textSha256;
      return {consentId:row.consent_id,leadId:row.lead_id,purpose:row.purpose,
        companyId:row.company_id,companySnapshot:decodeCompanySnapshot(row.company_snapshot),textVersion:row.text_version,
        templateSha256:row.template_sha256.trim(),textSha256,
        textSnapshot:integrityError?null:textSnapshot,integrityError,captureMethod:row.capture_method,
        verificationMethod:row.verification_method,grantedAt:iso(row.granted_at),
        status:row.status,revokedAt:iso(row.revoked_at)};
    });
  }

  async function revokeConsent(tokenHash, revokedAt) {
    return withTransaction(async client=>{
      const selected=await client.query(
        "select r.consent_id,r.consumed_at,c.lead_id,c.purpose,c.company_id,c.status,l.company_id as assigned_company_id from consent_revocation_credentials r join consent_records c on c.consent_id=r.consent_id join leads l on l.lead_id=c.lead_id where r.token_hash=$1 for update of r,c",
        [tokenHash]
      );
      if(!selected.rowCount)return {invalid:true};
      const row=selected.rows[0];
      if(row.consumed_at)return {consumed:true};
      if(row.status==="revoked"){
        await client.query("update consent_revocation_credentials set consumed_at=$1 where consent_id=$2",[revokedAt,row.consent_id]);
        return {alreadyRevoked:true,consentId:row.consent_id};
      }
      await client.query(
        "insert into consent_events(consent_id,actor_subject,event_type,details,created_at) values($1,'client_revocation_credential','consent.revoked',$2::jsonb,$3)",
        [row.consent_id,JSON.stringify({purpose:row.purpose,companyId:row.company_id,method:"separate_revocation_credential"}),revokedAt]);
      await client.query("update consent_records set status='revoked',revoked_at=$1 where consent_id=$2 and status='active'",[revokedAt,row.consent_id]);
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values('client_revocation_credential','consent.revoked','consent',$1,$2::jsonb)",
        [row.consent_id,JSON.stringify({leadId:row.lead_id,purpose:row.purpose,companyId:row.company_id,revokedAt})]);
      await client.query("update consent_revocation_credentials set consumed_at=$1 where consent_id=$2",[revokedAt,row.consent_id]);
      const affectedCompanyId = row.purpose === "company_transfer"
        ? (row.assigned_company_id === row.company_id ? row.company_id : null)
        : row.assigned_company_id;
      if (affectedCompanyId) {
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'company','privacy.consent_revoked','Согласие клиента отозвано',
            'Клиент отозвал согласие. Доступ к данным объекта через OBEKTIKA закрыт; прекратите дальнейшую обработку и выполните применимые обязанности по удалению или блокированию данных.',
            'lead',$1::uuid,'/company/leads','privacy.consent_revoked:'||$1::text||':'||u.user_id::text,$3
          from users u where u.role='company' and u.company_id=$2 and u.active=true
          on conflict (dedupe_key) do nothing`,[row.lead_id,affectedCompanyId,revokedAt]);
      }
      return {revoked:true,consentId:row.consent_id,leadId:row.lead_id,purpose:row.purpose,companyId:row.company_id};
    });
  }

  async function insertLead(record) {
    return withTransaction(async client => {
      // Serialize referrals with the same keyed phone hash to avoid concurrent duplicate misses.
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [record.phoneHash]);
      const prior = await client.query(
        `select lead_id from leads where phone_hash=$1 and status not in ('rejected','duplicate','closed')
         order by created_at asc limit 1`, [record.phoneHash]
      );
      const duplicateOf = prior.rows[0]?.lead_id ?? null;
      const initialStatus = duplicateOf ? "duplicate_check" : record.status;
      const inserted = await client.query(
        `insert into leads
         (lead_id,partner_id,client_name_cipher,client_phone_cipher,client_email_cipher,phone_hash,city,object_type,requested_service,budget_amount,
          consent_at,consent_version,referral_token_hash,status,duplicate_of,created_at,updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$16)
         returning lead_id,status`,
        [record.leadId,record.partnerId,record.clientNameCipher,record.clientPhoneCipher,record.clientEmailCipher||null,record.phoneHash,
         record.city,record.objectType,record.requestedService,record.budgetAmount,record.consentAt,
         record.consentVersion,record.referralTokenHash,initialStatus,duplicateOf,record.createdAt]
      );
      await client.query(
        `insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at)
         values ($1,null,$2,$3,null,$4)`,
        [record.leadId,initialStatus,record.partnerId,record.createdAt]
      );
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [record.partnerId,"lead.submitted","lead",record.leadId,JSON.stringify({ duplicateCandidate: Boolean(duplicateOf), initialStatus, source: "partner_portal" })]
      );
      if (!duplicateOf) {
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select user_id,'admin','lead.submitted','Новая заявка','Поступила новая партнёрская заявка. Откройте очередь заявок для проверки.',
            'lead',$1::uuid,'/admin/leads','lead.submitted:'||$1::text||':'||user_id::text,$2
          from users where role='admin' and active=true
          on conflict (dedupe_key) do nothing`,[record.leadId,record.createdAt]);
      }
      return { leadId: inserted.rows[0].lead_id, status: inserted.rows[0].status, duplicateCandidate: Boolean(duplicateOf) };
    });
  }

  async function getPartnerProfile(partnerId) {
    const result = await pool.query(
      `select partner_id,name_cipher,city,role,status,referral_code,created_at
       from partners where partner_id=$1 limit 1`,
      [partnerId]
    );
    if (!result.rowCount) return null;
    const row = result.rows[0];
    return {
      partnerId: row.partner_id, name: security.decrypt(row.name_cipher), city: row.city,
      role: row.role, status: row.status, referralCode: row.referral_code, createdAt: iso(row.created_at)
    };
  }

  async function listPartnerLeads(partnerId, { limit, offset }) {
    // Project data is visible to the referring partner only while client processing consent remains active.
    // The partner never receives client PII through this projection.
    const [items,count]=await Promise.all([
      pool.query(`select l.lead_id,l.city,l.object_type,l.requested_service,l.budget_amount,l.status,l.created_at,l.updated_at
        from leads l where l.partner_id=$1
          and exists(select 1 from consent_records c where c.lead_id=l.lead_id
            and c.purpose='client_processing' and c.status='active')
        order by l.created_at desc limit $2 offset $3`,[partnerId,limit,offset]),
      pool.query(`select count(*)::int as total from leads l where l.partner_id=$1
        and exists(select 1 from consent_records c where c.lead_id=l.lead_id
          and c.purpose='client_processing' and c.status='active')`,[partnerId])
    ]);
    return {items:items.rows.map(row=>({
      leadId:row.lead_id,city:row.city,objectType:row.object_type,requestedService:row.requested_service,
      budgetAmount:Number(row.budget_amount),status:row.status,createdAt:iso(row.created_at),updatedAt:iso(row.updated_at)
    })),total:count.rows[0].total};
  }

  async function getPartnerOverview(partnerId) {
    const result = await pool.query(
      `select l.status,count(*)::int as count from leads l where l.partner_id=$1
        and exists(select 1 from consent_records c where c.lead_id=l.lead_id
          and c.purpose='client_processing' and c.status='active')
        group by l.status`,
      [partnerId]
    );
    const statuses = Object.fromEntries(result.rows.map(row => [row.status, row.count]));
    const total = Object.values(statuses).reduce((sum, count) => sum + count, 0);
    return {
      total,
      statuses,
      awaitingReview: (statuses.submitted || 0) + (statuses.duplicate_check || 0) + (statuses.needs_info || 0),
      approved: statuses.approved || 0,
      inProgress: (statuses.transferred || 0) + (statuses.in_progress || 0) + (statuses.contract || 0),
      paid: statuses.paid || 0,
      closed: (statuses.closed || 0) + (statuses.rejected || 0) + (statuses.duplicate || 0)
    };
  }

  async function getAdminOverview() {
    const [applications, leads, companies, reports] = await Promise.all([
      pool.query("select status,count(*)::int as count from partner_applications group by status"),
      pool.query("select status,count(*)::int as count from leads group by status"),
      pool.query("select status,count(*)::int as count from companies group by status"),
      pool.query("select review_status,count(*)::int as count from company_deal_reports group by review_status")
    ]);
    const tally = (rows,key="status") => Object.fromEntries(rows.map(row=>[row[key],row.count]));
    const app=tally(applications.rows),lead=tally(leads.rows),company=tally(companies.rows),report=tally(reports.rows,"review_status");
    return {
      applications:{total:Object.values(app).reduce((a,b)=>a+b,0),pending:app.pending_review||0,approved:app.approved||0},
      leads:{total:Object.values(lead).reduce((a,b)=>a+b,0),review:(lead.submitted||0)+(lead.duplicate_check||0),approved:lead.approved||0,
        transferred:lead.transferred||0,active:(lead.in_progress||0)+(lead.contract||0),paid:lead.paid||0,closed:lead.closed||0},
      companies:{total:Object.values(company).reduce((a,b)=>a+b,0),active:company.active||0},
      reports:{pending:report.pending_review||0,confirmed:report.confirmed||0,disputed:report.disputed||0}
    };
  }

  async function listAdminPartners({ limit = 100, offset = 0, status = "active" } = {}) {
    if (!["active","archived"].includes(status)) throw new Error("INVALID_PARTNER_STATUS_FILTER");
    const rows = await pool.query(`select p.partner_id,p.name_cipher,p.contact_cipher,p.city,p.role,p.company_cipher,p.status,p.referral_code,p.created_at,
      count(l.lead_id)::int as lead_count,
      count(l.lead_id) filter (where l.status not in ('rejected','duplicate','closed'))::int as active_lead_count
      from partners p left join leads l on l.partner_id=p.partner_id
      where p.status=$3
      group by p.partner_id
      order by p.created_at desc limit $1 offset $2`, [limit, offset, status]);
    const total = await pool.query("select count(*)::int as total from partners where status=$1",[status]);
    return { items: rows.rows.map(row => ({
      partnerId: row.partner_id, name: decryptOrNull(row.name_cipher), contact: decryptOrNull(row.contact_cipher),
      company: decryptForDisplay(row.company_cipher).value, city: row.city, role: row.role, status: row.status,
      referralCode: row.referral_code, leadCount: row.lead_count, activeLeadCount: row.active_lead_count,
      createdAt: iso(row.created_at)
    })), total: total.rows[0].total };
  }

  async function setPartnerStatus({ partnerId, status, actorSubject, updatedAt }) {
    if (!["active","archived"].includes(status)) throw new Error("INVALID_PARTNER_STATUS");
    return withTransaction(async client => {
      const current = await client.query("select partner_id,status from partners where partner_id=$1 for update",[partnerId]);
      if (!current.rowCount) return null;
      const previousStatus = current.rows[0].status;
      if (previousStatus === status) return { partnerId, status, unchanged: true };
      await client.query("update partners set status=$1,updated_at=$2 where partner_id=$3",[status,updatedAt,partnerId]);
      // Preserve each staff account's own active flag. Partner status gates login/access,
      // while token_version invalidates every session issued before archive or restoration.
      await client.query("update users set token_version=token_version+1 where partner_id=$1 and role='partner'",[partnerId]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,'partner',$3,$4::jsonb)",
        [actorSubject,status==="archived"?"partner.archived":"partner.restored",partnerId,JSON.stringify({previousStatus,status,updatedAt})]);
      return { partnerId, status, previousStatus };
    });
  }

  async function listAdminPartnerLeads(partnerId, { limit = 100, offset = 0 } = {}) {
    const partner = await pool.query("select partner_id,name_cipher,company_cipher from partners where partner_id=$1 and status='active'", [partnerId]);
    if (!partner.rowCount) return null;
    const rows = await pool.query(`select l.lead_id,l.client_name_cipher,l.client_phone_cipher,l.client_email_cipher,l.city,l.object_type,l.requested_service,
      l.budget_amount,l.status,l.created_at,l.updated_at,l.contract_amount,l.paid_amount
      from leads l where l.partner_id=$1 order by l.created_at desc limit $2 offset $3`, [partnerId,limit,offset]);
    const count = await pool.query("select count(*)::int as total from leads where partner_id=$1", [partnerId]);
    const leadIds=rows.rows.map(row=>row.lead_id);
    const payments=leadIds.length?await pool.query(`select payment_id,lead_id,amount,payment_date,reference_cipher,created_by,created_at
      from verified_payments where lead_id=any($1::uuid[]) order by payment_date asc,created_at asc`,[leadIds]):{rows:[]};
    const paymentsByLead=new Map();
    for(const payment of payments.rows){
      if(!paymentsByLead.has(payment.lead_id))paymentsByLead.set(payment.lead_id,[]);
      paymentsByLead.get(payment.lead_id).push({paymentId:payment.payment_id,amount:Number(payment.amount),
        paymentDate:payment.payment_date,reference:decryptOrNull(payment.reference_cipher),
        confirmedBy:payment.created_by,confirmedAt:iso(payment.created_at)});
    }
    return { partner: { partnerId, name: decryptOrNull(partner.rows[0].name_cipher),
      company: decryptForDisplay(partner.rows[0].company_cipher).value }, total: count.rows[0].total,
      items: rows.rows.map(row => ({
        leadId: row.lead_id, clientName: decryptOrNull(row.client_name_cipher), clientPhone: decryptOrNull(row.client_phone_cipher), clientEmail: decryptOrNull(row.client_email_cipher),
        city: row.city, objectType: row.object_type, requestedService: row.requested_service,
        budgetAmount: Number(row.budget_amount), status: row.status, contractAmount: Number(row.contract_amount || 0),
        paidAmount: Number(row.paid_amount || 0), customerPayments:paymentsByLead.get(row.lead_id)||[],
        createdAt: iso(row.created_at), updatedAt: iso(row.updated_at)
      })) };
  }
  async function listAdminLeads({ status, q, limit, offset }) {
    const clauses = [];
    const args = [];
    if (status) { args.push(status); clauses.push(`l.status=${args.length}`); }
    if (q) { args.push(`%${q}%`); const p="$"+args.length; clauses.push(`(l.city ilike ${p} or l.object_type ilike ${p} or l.requested_service ilike ${p})`); }
    const where = clauses.length ? "where "+clauses.join(" and ") : "";
    const countArgs = [...args];
    args.push(limit,offset);
    const pageLimit="$"+(args.length-1), pageOffset="$"+args.length;
    // These are optional additive tables on older deployments. Avoid failing the
    // entire recommendations list when one migration has not yet been applied.
    const optionalTables = await pool.query(`select to_regclass('lead_contract_clearances') is not null as has_clearances,
      to_regclass('deal_commission_terms') is not null as has_terms,
      to_regclass('consent_records') is not null as has_consent_records,
      exists(select 1 from information_schema.columns where table_schema='public' and table_name='leads' and column_name='client_email_cipher') as has_client_email`);
    const hasClearances = optionalTables.rows[0]?.has_clearances === true;
    const hasCommissionTerms = optionalTables.rows[0]?.has_terms === true;
    const hasConsentRecords = optionalTables.rows[0]?.has_consent_records === true;
    const clientEmailExpr = optionalTables.rows[0]?.has_client_email === true ? "l.client_email_cipher" : "null::text";
    const contractsRecordedExpr = hasClearances
      ? "exists(select 1 from lead_contract_clearances cc where cc.lead_id=l.lead_id and trim(cc.platform_contract_number)<>'' and trim(cc.partner_contract_number)<>'' and cc.platform_contract_date is not null and cc.partner_contract_date is not null)"
      : "false";
    const commissionTermsExpr = hasCommissionTerms
      ? "exists(select 1 from deal_commission_terms dt where dt.lead_id=l.lead_id)"
      : "false";
    const companyConsentExpr = hasConsentRecords
      ? `(select jsonb_build_object('companyId',cc.company_id,'companyName',cc.company_snapshot->>'name')
          from consent_records cc
          where cc.lead_id=l.lead_id and cc.purpose='company_transfer' and cc.status='active'
            and cc.verification_method='email_otp'
          order by cc.granted_at desc limit 1)`
      : "null::jsonb";
    const items = await pool.query(
      `select l.lead_id,l.partner_id,p.name_cipher as partner_name_cipher,l.client_name_cipher,l.client_phone_cipher,${clientEmailExpr} as client_email_cipher,
       l.city,l.object_type,l.requested_service,l.budget_amount,l.status,l.consent_at,l.consent_version,l.internal_note_cipher,l.created_at,l.updated_at,
       ${contractsRecordedExpr} as contracts_recorded,
       ${commissionTermsExpr} as commission_terms_recorded,
       ${companyConsentExpr} as company_consent
       from leads l left join partners p on p.partner_id=l.partner_id ${where}
       order by l.created_at desc limit ${pageLimit} offset ${pageOffset}`, args);
    const count = await pool.query(`select count(*)::int as total from leads l ${where}`, countArgs);
    return { items: items.rows.map(row => ({
      leadId: row.lead_id, partnerId: row.partner_id, partnerName: decryptOrNull(row.partner_name_cipher),
      clientName: decryptOrNull(row.client_name_cipher), clientPhone: decryptOrNull(row.client_phone_cipher), clientEmail: decryptOrNull(row.client_email_cipher),
      city: row.city, objectType: row.object_type, requestedService: row.requested_service,
      budgetAmount: Number(row.budget_amount), status: row.status, consentAt: iso(row.consent_at), consentVersion: row.consent_version, internalNote: decryptOrNull(row.internal_note_cipher),
      createdAt: iso(row.created_at), updatedAt: iso(row.updated_at),
      contractsRecorded: row.contracts_recorded === true,
      commissionTermsRecorded: row.commission_terms_recorded === true,
      companyConsent: row.company_consent ? {
        companyId:row.company_consent.companyId,
        companyName:row.company_consent.companyName||null
      } : null
    })), total: count.rows[0].total };
  }

  async function listPartnerLeadEvents(partnerId, leadId, { limit = 100 } = {}) {
    // Partner sees only the lifecycle of their own referral and actual partner payouts.
    // Customer receipts, company identities, bank references and platform finance stay private.
    const settlementReady=await commissionSettlementSchemaReady();
    const [statuses, legacyPayouts, settlementPayouts] = await Promise.all([
      pool.query(`select e.old_status,e.new_status,e.created_at
        from lead_status_events e join leads l on l.lead_id=e.lead_id
        where l.partner_id=$1 and e.lead_id=$2
          and exists(select 1 from consent_records c where c.lead_id=l.lead_id
            and c.purpose='client_processing' and c.status='active')
        order by e.created_at asc limit $3`, [partnerId, leadId, limit]),
      pool.query(`select p.payment_kind,p.amount,p.payment_date,p.recorded_at
        from commission_payments p join leads l on l.lead_id=p.lead_id and l.partner_id=p.partner_id
        where l.partner_id=$1 and p.lead_id=$2
        order by p.recorded_at asc limit $3`, [partnerId, leadId, limit]),
      settlementReady
        ? pool.query(`select p.amount,p.payment_date,p.recorded_at
            from partner_commission_distributions p join leads l on l.lead_id=p.lead_id and l.partner_id=p.partner_id
            where l.partner_id=$1 and p.lead_id=$2
            order by p.recorded_at asc limit $3`, [partnerId, leadId, limit])
        : Promise.resolve({rows:[]})
    ]);
    const events = [
      ...statuses.rows.map(row => ({
        eventType: "status",
        title: row.old_status ? "Изменился этап рекомендации" : "Рекомендация создана",
        oldStatus: row.old_status, newStatus: row.new_status, createdAt: iso(row.created_at)
      })),
      ...legacyPayouts.rows.map(row => ({
        eventType: "partner_payout",
        title: row.payment_kind === "partner_first" ? "Первая выплата партнёру зафиксирована" : "Вторая выплата партнёру зафиксирована",
        description: Number(row.amount).toLocaleString("ru-RU") + " ₽ · " + dateOnly(row.payment_date),
        createdAt: iso(row.recorded_at)
      })),
      ...settlementPayouts.rows.map(row => ({
        eventType: "partner_payout",
        title: "Комиссия перечислена",
        description: Number(row.amount).toLocaleString("ru-RU") + " ₽ · " + dateOnly(row.payment_date),
        createdAt: iso(row.recorded_at)
      }))
    ];
    return events.sort((a,b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()).slice(-limit);
  }

  async function listCompanyLeadEvents(companyId, leadId, { limit = 100 } = {}) {
    // Company history is strictly scoped to its assigned lead and own reports.
    // Bank references, internal operator identities and commission transfers are excluded.
    const [statuses, reports, payments] = await Promise.all([
      pool.query(`select e.old_status,e.new_status,e.created_at
        from lead_status_events e join leads l on l.lead_id=e.lead_id
        where l.company_id=$1 and e.lead_id=$2
          and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
          and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
            and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')
        order by e.created_at asc limit $3`, [companyId, leadId, limit]),
      pool.query(`select report_id,review_status,reviewed_at,review_note_cipher,
          estimate_amount,contract_amount,payment_amount,payment_date,note_cipher,created_at
        from company_deal_reports r join leads l on l.lead_id=r.lead_id
        where r.company_id=$1 and r.lead_id=$2
          and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
          and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
            and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')
        order by r.created_at asc limit $3`, [companyId, leadId, limit]),
      pool.query(`select payment_id,amount,payment_date,created_at
        from verified_payments p join leads l on l.lead_id=p.lead_id
        where p.company_id=$1 and p.lead_id=$2
          and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
          and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
            and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')
        order by p.created_at asc limit $3`, [companyId, leadId, limit])
    ]);
    const events = [
      ...statuses.rows.map(row => ({
        eventType: "status", title: row.old_status ? "Изменился этап объекта" : "Объект передан компании",
        oldStatus: row.old_status, newStatus: row.new_status, createdAt: iso(row.created_at)
      })),
      ...reports.rows.flatMap(row => {
        const items = [{
          eventType: "company_report", title: "Отчёт отправлен",
          description: ["смета / сумма основного договора " + (row.contract_amount == null ? (row.estimate_amount == null ? "—" : Number(row.estimate_amount).toLocaleString("ru-RU") + " ₽") : Number(row.contract_amount).toLocaleString("ru-RU") + " ₽"),
            row.payment_amount == null ? null : "заявленная оплата " + Number(row.payment_amount).toLocaleString("ru-RU") + " ₽",
            dateOnly(row.payment_date) || null, decryptOrNull(row.note_cipher)].filter(Boolean).join(" · "),
          details: { reportId: row.report_id, reviewStatus: row.review_status }, createdAt: iso(row.created_at)
        }];
        if (row.reviewed_at) items.push({
          eventType: "report_review",
          title: row.review_status === "confirmed" ? "Отчёт подтверждён администратором" : "Администратор запросил уточнение",
          description: decryptOrNull(row.review_note_cipher),
          details: { reportId: row.report_id, reviewStatus: row.review_status },
          createdAt: iso(row.reviewed_at)
        });
        return items;
      }),
      ...payments.rows.map(row => ({
        eventType: "customer_payment", title: "Поступление оплаты подтверждено",
        description: Number(row.amount).toLocaleString("ru-RU") + " ₽ · " + dateOnly(row.payment_date),
        details: { paymentId: row.payment_id, amount: Number(row.amount), paymentDate: dateOnly(row.payment_date) },
        createdAt: iso(row.created_at)
      }))
    ];
    return events.sort((a,b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()).slice(-limit);
  }

  async function listAdminLeadEvents(leadId, { limit = 100 } = {}) {
    // One admin-only deal timeline combines workflow transitions with the existing
    // immutable audit, company-report, customer-payment and commission ledgers.
    // These records remain authoritative in their own tables; this is a read model only.
    const [statuses, audit, reports, customerPayments, commissionPayments] = await Promise.all([
      pool.query(`select old_status,new_status,actor_subject,note_cipher,created_at
        from lead_status_events where lead_id=$1 order by created_at asc limit $2`, [leadId, limit]),
      pool.query(`select action,actor_subject,details,created_at from audit_log
        where entity_type='lead' and entity_id=$1
          and action not in ('lead.status_changed','company.lead_status_changed')
        order by created_at asc limit $2`, [leadId, limit]),
      pool.query(`select r.report_id,r.review_status,r.reviewed_by,r.reviewed_at,r.review_note_cipher,r.note_cipher,
          r.estimate_amount,r.contract_amount,r.payment_amount,r.payment_date,r.created_at,
          submitted.actor_subject as submitted_by
        from company_deal_reports r
        left join lateral (
          select actor_subject from audit_log
          where entity_type='company_deal_report' and entity_id=r.report_id
            and action='company.deal_report_submitted'
          order by created_at asc limit 1
        ) submitted on true
        where r.lead_id=$1 order by r.created_at asc limit $2`, [leadId, limit]),
      pool.query(`select payment_id,amount,payment_date,created_by,created_at
        from verified_payments where lead_id=$1 order by created_at asc limit $2`, [leadId, limit]),
      pool.query(`select commission_payment_id,payment_kind,amount,payment_date,recorded_by,recorded_at
        from commission_payments where lead_id=$1 order by recorded_at asc limit $2`, [leadId, limit])
    ]);
    const events = [
      ...statuses.rows.map(row => ({
        eventType: "status", title: row.old_status ? "Изменён статус заявки" : "Заявка создана",
        oldStatus: row.old_status, newStatus: row.new_status, actorSubject: row.actor_subject,
        description: decryptOrNull(row.note_cipher), createdAt: iso(row.created_at)
      })),
      ...audit.rows.map(row => ({
        eventType: "audit", action: row.action, title: ({
          "lead.contracts_recorded": "Зафиксированы договоры",
          "lead.company_assigned": "Заявка передана строительной компании"
        })[row.action] || "Событие сделки",
        actorSubject: row.actor_subject, details: row.details || {}, createdAt: iso(row.created_at)
      })),
      ...reports.rows.flatMap(row => {
        const items = [{
          eventType: "company_report", title: "Компания отправила отчёт",
          description: ["Отчёт №" + row.report_id, row.review_status,
            (row.contract_amount ?? row.estimate_amount) != null
              ? "смета / сумма основного договора " + Number(row.contract_amount ?? row.estimate_amount).toLocaleString("ru-RU") + " ₽" : null,
            row.payment_amount != null ? "заявленная оплата " + Number(row.payment_amount).toLocaleString("ru-RU") + " ₽" : null,
            dateOnly(row.payment_date) || null, decryptOrNull(row.note_cipher)].filter(Boolean).join(" · "),
          actorSubject: row.submitted_by || null, details: { reportId: row.report_id, reviewStatus: row.review_status },
          createdAt: iso(row.created_at)
        }];
        if (row.reviewed_at) items.push({
          eventType: "report_review", title: row.review_status === "confirmed" ? "Отчёт компании подтверждён" : "В отчёте компании выявлены расхождения",
          description: decryptOrNull(row.review_note_cipher), actorSubject: row.reviewed_by,
          details: { reportId: row.report_id, reviewStatus: row.review_status },
          createdAt: iso(row.reviewed_at)
        });
        return items;
      }),
      ...customerPayments.rows.map(row => ({
        eventType: "customer_payment", title: "Подтверждена оплата клиента",
        description: Number(row.amount).toLocaleString("ru-RU") + " ₽ · " + dateOnly(row.payment_date),
        actorSubject: row.created_by, details: { paymentId: row.payment_id, amount: Number(row.amount), paymentDate: dateOnly(row.payment_date) },
        createdAt: iso(row.created_at)
      })),
      ...commissionPayments.rows.map(row => ({
        eventType: "commission_payment",
        title: ({ admin_single: "Зафиксирована выплата платформе", partner_first: "Зафиксирована первая выплата партнёру", partner_second: "Зафиксирована вторая выплата партнёру" })[row.payment_kind] || "Зафиксирована выплата по комиссии",
        description: Number(row.amount).toLocaleString("ru-RU") + " ₽ · " + dateOnly(row.payment_date),
        actorSubject: row.recorded_by,
        details: { paymentId: row.commission_payment_id, paymentKind: row.payment_kind, amount: Number(row.amount), paymentDate: dateOnly(row.payment_date) },
        createdAt: iso(row.recorded_at)
      }))
    ];
    return events.sort((a,b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()).slice(-limit);
  }

  async function reviewLead(leadId, { status, note, reviewerSubject, reviewedAt, allowedPreviousStatuses }) {
    return withTransaction(async client => {
      const locked = await client.query("select status from leads where lead_id=$1 for update", [leadId]);
      if (!locked.rowCount) return null;
      const previousStatus = locked.rows[0].status;
      if (!allowedPreviousStatuses.includes(previousStatus)) return { conflict: true, currentStatus: previousStatus };
      // A lead status is never proof of a commission transfer. Require all three
      // immutable payment records before allowing the legacy "reward_paid" label.
      if (status === "reward_paid") {
        const ledger = await client.query(
          "select count(distinct payment_kind)::int as count from commission_payments where lead_id=$1 and payment_kind in ('admin_single','partner_first','partner_second')",
          [leadId]
        );
        if (Number(ledger.rows[0]?.count || 0) !== 3)
          return { conflict: true, currentStatus: previousStatus, reason: "COMMISSION_LEDGER_NOT_COMPLETE" };
      }
      const noteCipher = note ? security.encrypt(note) : null;
      const updated = await client.query(
        `update leads set status=$1,internal_note_cipher=$2,reviewed_by=$3,reviewed_at=$4,updated_at=$4
         where lead_id=$5 and status=$6 returning lead_id,status`,
        [status,noteCipher,reviewerSubject,reviewedAt,leadId,previousStatus]
      );
      if (!updated.rowCount) return { conflict: true, currentStatus: previousStatus };
      await client.query(
        `insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at)
         values ($1,$2,$3,$4,$5,$6)`,
        [leadId,previousStatus,status,reviewerSubject,noteCipher,reviewedAt]
      );
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [reviewerSubject,"lead.status_changed","lead",leadId,JSON.stringify({ from: previousStatus, to: status })]
      );
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select u.user_id,'partner','lead.reviewed',
          case when $2='approved' then 'Заявка одобрена' when $2='rejected' then 'Заявка отклонена' else 'Обновлён статус заявки' end,
          case when $2='approved' then 'Администратор одобрил вашу заявку. Следующий этап — подготовка к передаче компании.'
               when $2='rejected' then 'Администратор изменил решение по заявке. Подробности доступны в защищённом кабинете.'
               else 'Администратор обновил статус вашей заявки. Откройте кабинет для подробностей.' end,
          'lead',$1::uuid,'/partner/leads','lead.reviewed:'||$1::text||':'||$2||':'||u.user_id::text,$3
        from leads l join partners p on p.partner_id=l.partner_id and p.status='active'
        join users u on u.partner_id=p.partner_id
        where l.lead_id=$1 and u.role='partner' and u.active=true
        on conflict (dedupe_key) do nothing`,[leadId,status,reviewedAt]);
      return { leadId: updated.rows[0].lead_id, previousStatus, status: updated.rows[0].status };
    });
  }

  async function listApplications({ status, limit, offset }) {
    const where = status ? "where status=$1" : "";
    const args = status ? [status,limit,offset] : [limit,offset];
    const lim = status ? "$2" : "$1", off = status ? "$3" : "$2";
    let rows;
    try{
      rows=await pool.query(
        `select a.application_id,a.name_cipher,a.contact_cipher,a.city,a.role,a.company_cipher,a.comment_cipher,a.status,a.created_at,a.consent_at,a.consent_version,
          exists(select 1 from partner_application_consent_records pc
            where pc.application_id=a.application_id and pc.text_version=a.consent_version
              and pc.checkbox_checked=true and pc.capture_method='server_signed_receipt' and pc.receipt_nonce is not null) as has_consent_evidence
         from partner_applications a ${where.replaceAll("status","a.status")} order by a.created_at desc limit ${lim} offset ${off}`,args
      );
    }catch(error){
      if(error?.code!=="42P01")throw error;
      rows=await pool.query(
        `select application_id,name_cipher,contact_cipher,city,role,company_cipher,comment_cipher,status,created_at,consent_at,consent_version
         from partner_applications ${where} order by created_at desc limit ${lim} offset ${off}`,args
      );
    }
    const count = await pool.query(`select count(*)::int as total from partner_applications ${where}`, status ? [status] : []);
    return { items: rows.rows.map(row => {
      const name = decryptForDisplay(row.name_cipher);
      const contact = decryptForDisplay(row.contact_cipher);
      const company = decryptForDisplay(row.company_cipher);
      const comment = decryptForDisplay(row.comment_cipher);
      return {
        applicationId: row.application_id, name: name.value, contact: contact.value,
        city: row.city, role: row.role, company: company.value, comment: comment.value,
        dataUnavailable: name.unavailable || contact.unavailable || company.unavailable || comment.unavailable,
        status: row.status, createdAt: iso(row.created_at), consentAt: iso(row.consent_at), consentVersion: row.consent_version, hasConsentEvidence: row.has_consent_evidence===true
      };
    }), total: count.rows[0].total };
  }

  async function reviewApplication(applicationId, { status, note, reviewerSubject, reviewedAt, allowedPreviousStatuses }) {
    return withTransaction(async client => {
      const current = await client.query("select * from partner_applications where application_id=$1 for update", [applicationId]);
      if (!current.rowCount) return null;
      const row = current.rows[0];
      if (!allowedPreviousStatuses.includes(row.status)) return { conflict: true, currentStatus: row.status };
      let invitation = null;
      if (status === "approved") {
        let consentEvidence;
        try{
          consentEvidence=await client.query(
            "select 1 from partner_application_consent_records where application_id=$1 and text_version=$2 and subject_email_hash=$3 and checkbox_checked=true and capture_method='server_signed_receipt' and receipt_nonce is not null limit 1",
            [applicationId,row.consent_version,row.email_hash]
          );
        }catch(error){if(error?.code==="42P01")return {consentMissing:true,currentStatus:row.status};throw error;}
        if(!consentEvidence.rowCount)return {consentMissing:true,currentStatus:row.status};
        // Serialize approval attempts for the same contact across separate applications.
        await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [row.contact_hash]);
        const existingAccount = await client.query("select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [row.contact_hash]);
        if (existingAccount.rowCount) return { conflict: true, currentStatus: row.status, reason: "CONTACT_ALREADY_REGISTERED" };
        const liveInvitation = await client.query(
          "select invitation_id from partner_invitations where contact_hash=$1 and consumed_at is null and expires_at>$2 limit 1",
          [row.contact_hash, reviewedAt]
        );
        if (liveInvitation.rowCount) return { conflict: true, currentStatus: row.status, reason: "INVITATION_ALREADY_ISSUED" };
        invitation = await issuePartnerInvitation(client, row, { security, reviewerSubject, reviewedAt });
      }
      await client.query(
        `update partner_applications set status=$1,reviewed_by=$2,reviewed_at=$3,review_note_cipher=$4 where application_id=$5`,
        [status,reviewerSubject,reviewedAt,note ? security.encrypt(note) : null,applicationId]);
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [reviewerSubject,"application.reviewed","partner_application",applicationId,JSON.stringify({ from: row.status, to: status })]);
      return { applicationId, previousStatus: row.status, status, invitation };
    });
  }

  async function reissueInvitation(applicationId, { reviewerSubject, reviewedAt }) {
    return withTransaction(async client => {
      const selected = await client.query("select * from partner_applications where application_id=$1 for update", [applicationId]);
      if (!selected.rowCount) return null;
      const application = selected.rows[0];
      if (application.status !== "approved") return { conflict: true, currentStatus: application.status };
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [application.contact_hash]);
      const existingAccount = await client.query("select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [application.contact_hash]);
      if (existingAccount.rowCount) return { conflict: true, currentStatus: application.status, reason: "CONTACT_ALREADY_REGISTERED" };
      const otherLiveInvitation = await client.query(
        "select invitation_id from partner_invitations where contact_hash=$1 and application_id<>$2 and consumed_at is null and expires_at>$3 limit 1",
        [application.contact_hash, applicationId, reviewedAt]
      );
      if (otherLiveInvitation.rowCount) return { conflict: true, currentStatus: application.status, reason: "INVITATION_ALREADY_ISSUED" };
      let consentEvidence;
      try{
        consentEvidence=await client.query(
          "select 1 from partner_application_consent_records where application_id=$1 and text_version=$2 and subject_email_hash=$3 and checkbox_checked=true and capture_method='server_signed_receipt' and receipt_nonce is not null limit 1",
          [applicationId,application.consent_version,application.email_hash]
        );
      }catch(error){if(error?.code==="42P01")return {consentMissing:true,currentStatus:application.status};throw error;}
      if(!consentEvidence.rowCount)return {consentMissing:true,currentStatus:application.status};
      await client.query("update partner_invitations set consumed_at=$1 where application_id=$2 and consumed_at is null", [reviewedAt,applicationId]);
      const invitation = await issuePartnerInvitation(client, application, { security, reviewerSubject, reviewedAt });
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,$3,$4,$5::jsonb)", [reviewerSubject,"partner.invitation_reissued","partner_application",applicationId,JSON.stringify({ expiresAt: invitation.expiresAt })]);
      return invitation;
    });
  }
  async function activateInvitation(tokenHash, passwordHash, activatedAt) {
    return withTransaction(async client => {
      return activatePartnerInvitation(client, { tokenHash, passwordHash, activatedAt, security });
    });
  }


  async function bootstrapAdmin({ emailHash, emailCipher, phoneCipher, passwordHash, createdAt }) {
    return withTransaction(async client => {
      // Serialize all first-admin attempts. Only one transaction can pass this gate.
      await client.query("select pg_advisory_xact_lock(hashtextextended('plaster:first-admin-bootstrap', 0))");
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [emailHash]);
      const admins = await client.query("select user_id from users where role='admin' limit 1");
      if (admins.rowCount) return { alreadyExists: true };
      const existing = await client.query("select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [emailHash]);
      if (existing.rowCount) return { emailConflict: true };
      const inserted = await client.query(
        "insert into users(login_hash,login_cipher,email_hash,email_cipher,phone_cipher,password_hash,role,active,created_at) values ($1,$2,$1,$2,$3,$4,'admin',true,$5) returning user_id",
        [emailHash,emailCipher,phoneCipher,passwordHash,createdAt]
      );
      return { created: true, userId: inserted.rows[0].user_id };
    });
  }

  async function createCompany({ companyId, nameCipher, contactCipher, contactHash, passwordHash, createdAt, actorSubject, companyProfile = null, companyPhoneCipher = null }) {
    return withTransaction(async client => {
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [contactHash]);
      const exists = await client.query("select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [contactHash]);
      if (exists.rowCount) return { conflict: true };
      if (companyProfile?.inn) {
        await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", ["company-inn:"+companyProfile.inn]);
        const innExists = await client.query("select company_id from companies where inn=$1 limit 1", [companyProfile.inn]);
        if (innExists.rowCount) return { innConflict: true };
        await client.query(`insert into companies(company_id,name_cipher,contact_cipher,contact_hash,status,created_at,updated_at,
          inn,ogrn,kpp,full_name_cipher,legal_address_cipher,registry_status,registration_date,okved,registry_checked_at,registry_source,
          representative_name_cipher,representative_position_cipher,representative_verification_status)
          values ($1,$2,$3,$4,'active',$5,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,'pending')`,
          [companyId,nameCipher,contactCipher,contactHash,createdAt,companyProfile.inn,companyProfile.ogrn,companyProfile.kpp,
            companyProfile.fullNameCipher,companyProfile.legalAddressCipher,companyProfile.registryStatus,companyProfile.registrationDate,
            companyProfile.okved,companyProfile.registryCheckedAt,companyProfile.registrySource,companyProfile.representativeNameCipher,
            companyProfile.representativePositionCipher]);
      } else {
        await client.query("insert into companies(company_id,name_cipher,contact_cipher,contact_hash,status,created_at,updated_at) values ($1,$2,$3,$4,'active',$5,$5)",
          [companyId,nameCipher,contactCipher,contactHash,createdAt]);
      }
      if (companyPhoneCipher) await client.query("update companies set company_phone_cipher=$1 where company_id=$2",[companyPhoneCipher,companyId]);
      const userInsert = await client.query("insert into users(login_hash,login_cipher,email_hash,email_cipher,password_hash,role,company_id,active,created_at) values ($1,$2,$1,$2,$3,'company',$4,true,$5) returning user_id",
        [contactHash,contactCipher,passwordHash,companyId,createdAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.created','company',$2,$3::jsonb)",
        [actorSubject,companyId,JSON.stringify({ createdAt, inn: companyProfile?.inn || null, representativeVerificationStatus: companyProfile ? "pending" : "unverified" })]);
      return { companyId, userId: userInsert.rows[0].user_id };
    });
  }

  async function listCompanies({ limit = 100, offset = 0 } = {}) {
    let result;
    try {
      result = await pool.query(`select company_id,name_cipher,contact_cipher,status,created_at,company_phone_cipher,inn,ogrn,kpp,full_name_cipher,legal_address_cipher,privacy_policy_url,
        registry_status,registration_date,okved,registry_checked_at,registry_source,representative_name_cipher,
        representative_position_cipher,representative_verification_status,representative_verified_at
        from companies order by created_at desc limit $1 offset $2`,[limit,offset]);
      return result.rows.map(row => ({
        companyId: row.company_id, name: security.decrypt(row.name_cipher), contact: decryptOrNull(row.contact_cipher), phone: decryptOrNull(row.company_phone_cipher), status: row.status, createdAt: iso(row.created_at),
        inn: row.inn || null, ogrn: row.ogrn || null, kpp: row.kpp || null,
        legalName: row.full_name_cipher ? security.decrypt(row.full_name_cipher) : null,
        legalAddress: row.legal_address_cipher ? security.decrypt(row.legal_address_cipher) : null,
        privacyPolicyUrl: row.privacy_policy_url || null,
        registryStatus: row.registry_status || null, registrationDate: row.registration_date || null, okved: row.okved || null,
        registryCheckedAt: iso(row.registry_checked_at), registrySource: row.registry_source || null,
        representativeName: row.representative_name_cipher ? security.decrypt(row.representative_name_cipher) : null,
        representativePosition: row.representative_position_cipher ? security.decrypt(row.representative_position_cipher) : null,
        representativeVerificationStatus: row.representative_verification_status || "unverified",
        representativeVerifiedAt: iso(row.representative_verified_at)
      }));
    } catch (error) {
      if (error?.code !== "42703") throw error;
      result = await pool.query("select company_id,name_cipher,status,created_at from companies order by created_at desc limit $1 offset $2",[limit,offset]);
      return result.rows.map(row => ({ companyId: row.company_id, name: security.decrypt(row.name_cipher), status: row.status, createdAt: iso(row.created_at), representativeVerificationStatus: "unverified" }));
    }
  }

  async function setCompanyStatus({ companyId, status, actorSubject, updatedAt }) {
    if (!["active","paused"].includes(status)) throw new Error("INVALID_COMPANY_STATUS");
    return withTransaction(async client => {
      const current = await client.query("select company_id,status from companies where company_id=$1 for update",[companyId]);
      if (!current.rowCount) return null;
      const previousStatus = current.rows[0].status;
      if (previousStatus === status) return { companyId, status, unchanged: true };
      await client.query("update companies set status=$1,updated_at=$2 where company_id=$3",[status,updatedAt,companyId]);
      // Revoke existing sessions and prevent new logins while archived; restore the company account on reactivation.
      await client.query("update users set active=$1,token_version=token_version+1 where company_id=$2 and role='company'",[status==="active",companyId]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,'company',$3,$4::jsonb)",
        [actorSubject,status==="paused"?"company.archived":"company.restored",companyId,JSON.stringify({previousStatus,status,updatedAt})]);
      return { companyId, status, previousStatus };
    });
  }

  async function updateCompanyProfile({ companyId, companyProfile, actorSubject, updatedAt }) {
    return withTransaction(async client => {
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", ["company-inn:"+companyProfile.inn]);
      const duplicate = await client.query("select company_id from companies where inn=$1 and company_id<>$2 limit 1", [companyProfile.inn,companyId]);
      if (duplicate.rowCount) return { innConflict: true };
      const current = await client.query("select company_id from companies where company_id=$1 for update", [companyId]);
      if (!current.rowCount) return null;
      if (companyProfile.companyPhoneCipher) await client.query("update companies set company_phone_cipher=$1 where company_id=$2",[companyProfile.companyPhoneCipher,companyId]);
      await client.query(`update companies set inn=$1,ogrn=$2,kpp=$3,full_name_cipher=$4,legal_address_cipher=$5,
        registry_status=$6,registration_date=$7,okved=$8,registry_checked_at=$9,registry_source=$10,
        representative_name_cipher=$11,representative_position_cipher=$12,
        representative_verification_status='pending',representative_verified_at=null,
        representative_verified_by=null,representative_note_cipher=null,updated_at=$13
        where company_id=$14`,
        [companyProfile.inn,companyProfile.ogrn,companyProfile.kpp,companyProfile.fullNameCipher,companyProfile.legalAddressCipher,
          companyProfile.registryStatus,companyProfile.registrationDate,companyProfile.okved,companyProfile.registryCheckedAt,
          companyProfile.registrySource,companyProfile.representativeNameCipher,companyProfile.representativePositionCipher,updatedAt,companyId]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.profile.updated','company',$2,$3::jsonb)",
        [actorSubject,companyId,JSON.stringify({inn:companyProfile.inn,registryCheckedAt:companyProfile.registryCheckedAt,representativeVerificationStatus:"pending"})]);
      return {companyId};
    });
  }

  async function updateCompanyPrivacyPolicyUrl({ companyId, privacyPolicyUrl, actorSubject, updatedAt }) {
    return withTransaction(async client => {
      const current=await client.query("select company_id from companies where company_id=$1 for update",[companyId]);
      if(!current.rowCount)return null;
      await client.query("update companies set privacy_policy_url=$1,updated_at=$2 where company_id=$3",
        [privacyPolicyUrl,updatedAt,companyId]);
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'company.privacy_policy_updated','company',$2,$3::jsonb)",
        [actorSubject,companyId,JSON.stringify({privacyPolicyUrl,updatedAt})]
      );
      return {companyId,privacyPolicyUrl};
    });
  }

  async function updateCompanyRepresentativeVerification({ companyId, status, noteCipher, actorSubject, verifiedAt }) {
    return withTransaction(async client => {
      const current = await client.query("select company_id from companies where company_id=$1 for update",[companyId]);
      if (!current.rowCount) return null;
      await client.query(`update companies set representative_verification_status=$1,
        representative_verified_at=$2,representative_verified_by=$3,representative_note_cipher=$4,updated_at=$2
        where company_id=$5`,[status,status==="verified"?verifiedAt:null,status==="verified"?actorSubject:null,noteCipher,companyId]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,'company',$3,$4::jsonb)",
        [actorSubject,"company.representative."+status,companyId,JSON.stringify({status,verifiedAt:status==="verified"?verifiedAt:null})]);
      return {companyId,status,verifiedAt:status==="verified"?verifiedAt:null};
    });
  }

  async function getCompanyProfile(companyId) {
    const result = await pool.query(`select company_id,name_cipher,contact_cipher,status,company_phone_cipher,inn,ogrn,kpp,full_name_cipher,legal_address_cipher,privacy_policy_url,
      registry_status,registration_date,okved,registry_checked_at,registry_source,representative_name_cipher,
      representative_position_cipher,representative_verification_status,representative_verified_at
      from companies where company_id=$1`,[companyId]);
    const row=result.rows[0];
    if(!row)return null;
    return {
      companyId:row.company_id,name:security.decrypt(row.name_cipher),contact:decryptOrNull(row.contact_cipher),phone:decryptOrNull(row.company_phone_cipher),status:row.status,inn:row.inn||null,ogrn:row.ogrn||null,kpp:row.kpp||null,
      legalName:row.full_name_cipher?security.decrypt(row.full_name_cipher):null,
      legalAddress:row.legal_address_cipher?security.decrypt(row.legal_address_cipher):null,
      privacyPolicyUrl:row.privacy_policy_url||null,
      registryStatus:row.registry_status||null,registrationDate:row.registration_date||null,okved:row.okved||null,
      registryCheckedAt:iso(row.registry_checked_at),registrySource:row.registry_source||null,
      representativeName:row.representative_name_cipher?security.decrypt(row.representative_name_cipher):null,
      representativePosition:row.representative_position_cipher?security.decrypt(row.representative_position_cipher):null,
      representativeVerificationStatus:row.representative_verification_status||"unverified",
      representativeVerifiedAt:iso(row.representative_verified_at)
    };
  }

  async function saveLeadContractClearance(leadId, contracts) {
    return withTransaction(async client => {
      const lead = await client.query("select status,company_id from leads where lead_id=$1 for update",[leadId]);
      if (!lead.rowCount) return null;
      if (lead.rows[0].status !== "approved" || lead.rows[0].company_id) return { conflict: true };
      await client.query(
        `insert into lead_contract_clearances
         (lead_id,platform_contract_number,platform_contract_date,partner_contract_number,partner_contract_date,recorded_by,recorded_at)
         values($1,$2,$3,$4,$5,$6,$7)
         on conflict(lead_id) do update set platform_contract_number=excluded.platform_contract_number,
         platform_contract_date=excluded.platform_contract_date,partner_contract_number=excluded.partner_contract_number,
         partner_contract_date=excluded.partner_contract_date,recorded_by=excluded.recorded_by,recorded_at=excluded.recorded_at`,
        [leadId,contracts.platformContractNumber,contracts.platformContractDate,contracts.partnerContractNumber,
         contracts.partnerContractDate,contracts.actorSubject,contracts.recordedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'lead.contracts_recorded','lead',$2,$3::jsonb)",
        [contracts.actorSubject,leadId,JSON.stringify({platformContractNumber:contracts.platformContractNumber,platformContractDate:contracts.platformContractDate,partnerContractNumber:contracts.partnerContractNumber,partnerContractDate:contracts.partnerContractDate})]);
      return {leadId,contractsRecorded:true,recordedAt:contracts.recordedAt};
    });
  }

  async function assignLeadToCompany(leadId, companyId, { actorSubject, assignedAt, consentEvidenceConfirmed = false, consentEvidenceReference = "" }) {
    return withTransaction(async client => {
      const company = await client.query("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,privacy_policy_url,representative_verification_status from companies where company_id=$1 and status='active' for share",[companyId]);
      if (!company.rowCount) return { invalidCompany: true };
      if (company.rows[0].representative_verification_status !== "verified") return { representativeUnverified: true };
      const lead = await client.query("select status,company_id,partner_id,city,object_type,requested_service from leads where lead_id=$1 for update",[leadId]);
      if (!lead.rowCount) return null;
      const row = lead.rows[0];
      const processingConsent = await client.query(
        "select consent_id from consent_records where lead_id=$1 and purpose='client_processing' and status='active' limit 1 for share",
        [leadId]
      );
      if (!processingConsent.rowCount) return { consentInvalid: true, currentStatus: row.status };
      const transferConsent = await client.query(
        "select consent_id,text_version,granted_at,company_snapshot,verification_method from consent_records where lead_id=$1 and purpose='company_transfer' and company_id=$2 and status='active' order by granted_at desc limit 1 for share",
        [leadId,companyId]
      );
      if (!transferConsent.rowCount) return { companyConsentMissing: true, currentStatus: row.status };
      const companyEvidence = transferConsent.rows[0];
      if (companyEvidence.verification_method !== "email_otp") return { companyConsentIdentityUnverified: true, currentStatus: row.status };
      const companySnapshot = decodeCompanySnapshot(companyEvidence.company_snapshot);
      const currentCompany = company.rows[0];
      const currentCompanyName = decryptOrNull(currentCompany.full_name_cipher) || decryptOrNull(currentCompany.name_cipher);
      const currentCompanyAddress = decryptOrNull(currentCompany.legal_address_cipher) || "";
      if (!companySnapshot || companySnapshot.companyId !== companyId ||
          companySnapshot.name !== currentCompanyName || companySnapshot.inn !== currentCompany.inn ||
          companySnapshot.address !== currentCompanyAddress || companySnapshot.privacyPolicyUrl !== currentCompany.privacy_policy_url) {
        return { companyConsentMismatch: true, currentStatus: row.status };
      }
      if (!companySnapshot.lead || companySnapshot.lead.city !== row.city ||
          companySnapshot.lead.objectType !== row.object_type ||
          companySnapshot.lead.requestedService !== row.requested_service) {
        return { leadDetailsChanged: true, currentStatus: row.status };
      }
      if (row.status !== "approved" || row.company_id) return { conflict: true, currentStatus: row.status };
      const contracts = await client.query("select 1 from lead_contract_clearances where lead_id=$1 and platform_contract_number<>'' and partner_contract_number<>'' and platform_contract_date is not null and partner_contract_date is not null",[leadId]);
      if (!contracts.rowCount) return { contractsMissing: true, currentStatus: row.status };
      const terms = await client.query("select 1 from deal_commission_terms where lead_id=$1 and company_id=$2",[leadId,companyId]);
      if (!terms.rowCount) return { commissionTermsMissing: true, currentStatus: row.status };
      await client.query("update leads set company_id=$1,company_assigned_at=$2,status='transferred',updated_at=$2 where lead_id=$3",
        [companyId,assignedAt,leadId]);
      const documentRegistry=await client.query(
        `select to_regclass('public.documents') as documents,
                to_regclass('public.document_audit_events') as audit_events,
                exists(select 1 from pg_constraint
                  where conrelid=to_regclass('public.document_audit_events')
                    and pg_get_constraintdef(oid) like '%document.assigned_company_linked%') as assignment_event_supported`
      );
      if(documentRegistry.rows[0]?.documents && documentRegistry.rows[0]?.audit_events &&
         documentRegistry.rows[0]?.assignment_event_supported===true) {
        const linkedPartnerDocuments=await client.query(
          `update documents set company_id=$1
           where lead_id=$2 and partner_id=$3 and company_id is null
             and category='partner_source_material' and audience='assigned_parties_and_admin'
           returning document_id`,
          [companyId,leadId,row.partner_id]
        );
        for(const document of linkedPartnerDocuments.rows) {
          await client.query(
            `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
             values($1,null,$2,'document.assigned_company_linked',$3::jsonb,$4)`,
            [document.document_id,actorSubject,JSON.stringify({companyId,leadId}),assignedAt]
          );
        }
      }

      await client.query("insert into lead_status_events(lead_id,old_status,new_status,actor_subject,created_at) values ($1,'approved','transferred',$2,$3)",
        [leadId,actorSubject,assignedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'lead.company_assigned','lead',$2,$3::jsonb)",
        [actorSubject,leadId,JSON.stringify({
          companyId, partnerId: row.partner_id, assignedAt,
          clientProcessingConsentId: processingConsent.rows[0].consent_id,
          companyTransferConsentId: companyEvidence.consent_id,
          companyTransferConsentVersion: companyEvidence.text_version,
          companyTransferConsentGrantedAt: iso(companyEvidence.granted_at)
        })]);
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select u.user_id,u.role,'lead.company_assigned',
          case when u.role='partner' then 'Заявка передана компании' else 'Новая заявка назначена компании' end,
          case when u.role='partner' then 'Ваша заявка передана строительной компании. Следите за ходом работы в кабинете.'
               else 'Вам назначена новая заявка. Откройте список объектов в кабинете компании.' end,
          'lead',$1::uuid,case when u.role='partner' then '/partner/leads' else '/company/leads' end,
          'lead.company_assigned:'||$1::text||':'||u.user_id::text,$3
        from users u left join partners p on p.partner_id=u.partner_id
        where u.active=true and ((u.role='partner' and u.partner_id=$2 and p.status='active') or (u.role='company' and u.company_id=$4))
        on conflict (dedupe_key) do nothing`,[leadId,row.partner_id,assignedAt,companyId]);
      return { leadId, companyId, status: "transferred" };
    });
  }

  async function listCompanyLeads(companyId, { status, limit = 25, offset = 0 } = {}) {
    const where = status ? "and l.status=$2" : "";
    const args = status ? [companyId,status,limit,offset] : [companyId,limit,offset];
    const lim = status ? "$3" : "$2", off = status ? "$4" : "$3";
    const activeConsentScope = `and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
      and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
        and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')`;
    const rows = await pool.query(`select l.lead_id,l.client_name_cipher,l.client_phone_cipher,l.client_email_cipher,l.city,l.object_type,l.requested_service,l.status,l.consent_at,l.consent_version,l.created_at,l.updated_at
      from leads l where l.company_id=$1 ${activeConsentScope} ${where} order by l.company_assigned_at desc limit ${lim} offset ${off}`,args);
    const count = await pool.query(`select count(*)::int as total from leads l where l.company_id=$1 ${activeConsentScope} ${where}`,status?[companyId,status]:[companyId]);
    return { items: rows.rows.map(row => ({ leadId: row.lead_id, clientName: decryptOrNull(row.client_name_cipher),
      clientPhone: decryptOrNull(row.client_phone_cipher), clientEmail: decryptOrNull(row.client_email_cipher), city: row.city, objectType: row.object_type,
      requestedService: row.requested_service, status: row.status, consentAt: iso(row.consent_at), consentVersion: row.consent_version, createdAt: iso(row.created_at), updatedAt: iso(row.updated_at) })),
      total: Number(count.rows[0]?.total ?? 0) };
  }

  async function updateCompanyLead(leadId, companyId, { status, note, workCompleted, actorSubject, updatedAt }) {
    return withTransaction(async client => {
      const lead = await client.query(`select l.status from leads l where l.lead_id=$1 and l.company_id=$2
        and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
        and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
          and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')
        for update of l`,[leadId,companyId]);
      if (!lead.rowCount) return null; // deliberately indistinguishable from an unassigned lead
      const activeConsents = await client.query(
        "select purpose from consent_records where lead_id=$1 and status='active' and ((purpose='client_processing' and company_id is null) or (purpose='company_transfer' and company_id=$2 and verification_method='email_otp')) for share",
        [leadId,companyId]
      );
      const consentPurposes = new Set(activeConsents.rows.map(row=>row.purpose));
      if (!consentPurposes.has("client_processing") || !consentPurposes.has("company_transfer")) return null;
      const previousStatus = lead.rows[0].status;
      const allowed = { in_progress: ["transferred"], rejected: ["transferred"], contract: ["in_progress"], closed: ["in_progress", "contract"], paid: ["contract"] };
      if (!(allowed[status] || []).includes(previousStatus)) return { conflict: true, currentStatus: previousStatus };
      if (status === "paid" && workCompleted !== true)
        return { conflict: true, currentStatus: previousStatus };
      const noteCipher = note ? security.encrypt(note) : null;
      await client.query("update leads set status=$1,internal_note_cipher=coalesce($2,internal_note_cipher),company_responded_at=$3,updated_at=$3 where lead_id=$4 and company_id=$5",
        [status,noteCipher,updatedAt,leadId,companyId]);
      await client.query("insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at) values ($1,$2,$3,$4,$5,$6)",
        [leadId,previousStatus,status,actorSubject,noteCipher,updatedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.lead_status_changed','lead',$2,$3::jsonb)",
        [actorSubject,leadId,JSON.stringify({ companyId, from: previousStatus, to: status })]);
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select u.user_id,u.role,'lead.status_changed','Изменился статус объекта',
          case when $2='paid' then 'Строительная компания отметила объект завершённым.' else 'Строительная компания обновила статус вашей заявки.' end,
          'lead',$1::uuid,case when u.role='partner' then '/partner/leads' else '/admin/leads' end,
          'lead.status_changed:'||$1::text||':'||$2||':'||u.user_id::text,$3
        from users u join leads l on l.lead_id=$1
        left join partners p on p.partner_id=l.partner_id and p.status='active'
        where u.active=true and ((u.role='partner' and u.partner_id=l.partner_id and p.partner_id is not null) or u.role='admin')
        on conflict (dedupe_key) do nothing`,[leadId,status,updatedAt]);

      return { leadId, previousStatus, status };
    });
  }

  async function insertCompanyDealReport(leadId, companyId, report, { actorSubject, createdAt }) {
    return withTransaction(async client => {
      const locked = await client.query(
        `select l.partner_id,l.status,l.contract_amount from leads l where l.lead_id=$1 and l.company_id=$2
         and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
         and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
           and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')
         for update of l`,
        [leadId,companyId]
      );
      if (!locked.rowCount) return null;
      const activeConsents = await client.query(
        "select purpose from consent_records where lead_id=$1 and status='active' and ((purpose='client_processing' and company_id is null) or (purpose='company_transfer' and company_id=$2 and verification_method='email_otp')) for share",
        [leadId,companyId]
      );
      const consentPurposes = new Set(activeConsents.rows.map(row=>row.purpose));
      if (!consentPurposes.has("client_processing") || !consentPurposes.has("company_transfer")) return null;
      if (!["in_progress","contract","paid","reward_due"].includes(locked.rows[0].status))
        return { conflict: true, currentStatus: locked.rows[0].status };
      const approvedContract=Number(locked.rows[0].contract_amount||0);
      const approvedContractKopeks=toKopeks(approvedContract);
      if (report.contractAmount!==null && toKopeks(report.contractAmount)!==approvedContractKopeks)
        return { conflict:true,reason:"REPORT_CONTRACT_AMOUNT_MISMATCH" };
      if (report.estimateAmount!==null && toKopeks(report.estimateAmount)!==approvedContractKopeks)
        return { conflict:true,reason:"REPORT_ESTIMATE_AMOUNT_MISMATCH" };
      const inserted = await client.query(
        `insert into company_deal_reports
         (lead_id,company_id,partner_id,contacted_at,estimate_amount,contract_amount,payment_amount,payment_date,note_cipher,created_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         returning report_id,review_status,created_at`,
        [leadId,companyId,locked.rows[0].partner_id,report.contactedAt,report.estimateAmount,
         report.contractAmount,report.paymentAmount,report.paymentDate,report.noteCipher,createdAt]
      );
      const row=inserted.rows[0];
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.deal_report_submitted','company_deal_report',$2,$3::jsonb)",
        [actorSubject,row.report_id,JSON.stringify({leadId,companyId,partnerId:locked.rows[0].partner_id,reviewStatus:"pending_review"})]
      );
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select user_id,'admin','company.report_submitted','Новый отчёт строительной компании',
          'Строительная компания отправила отчёт по объекту. Требуется проверка.',
          'report',$1::uuid,'/admin/company-reports','company.report_submitted:'||$1::text||':'||user_id::text,$2
        from users where role='admin' and active=true
        on conflict (dedupe_key) do nothing`,[row.report_id,createdAt]);
      return { reportId: row.report_id, reviewStatus: row.review_status, createdAt: iso(row.created_at) };
    });
  }

  async function reviewCompanyDealReport(reportId, { status, note, reviewerSubject, reviewedAt }) {
    return withTransaction(async client => {
      const locked = await client.query(
        "select review_status,lead_id,contract_amount from company_deal_reports where report_id=$1 for update",
        [reportId]
      );
      if (!locked.rowCount) return null;
      const previousStatus = locked.rows[0].review_status;
      if (previousStatus !== "pending_review") return { conflict: true, currentStatus: previousStatus };
      const noteCipher = note ? security.encrypt(note) : null;
      const updated = await client.query(
        "update company_deal_reports set review_status=$1,reviewed_by=$2,reviewed_at=$3,review_note_cipher=$4 where report_id=$5 and review_status='pending_review' returning report_id,review_status",
        [status,reviewerSubject,reviewedAt,noteCipher,reportId]
      );
      if (!updated.rowCount) return { conflict: true, currentStatus: previousStatus };
      // Company reports do not redefine the approved contract/commission base. The approved estimate
      // saved in commission terms remains authoritative; reported extra work is not commissionable.
      await client.query(
        "insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,'company_deal_report',$3,$4::jsonb)",
        [reviewerSubject,status==="confirmed"?"company.deal_report_confirmed":"company.deal_report_disputed",reportId,
          JSON.stringify({from:previousStatus,to:status,noteCipher,reviewedAt,contractAmountApplied:0,approvedContractAmountUnchanged:true})]
      );
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select u.user_id,'company','company.report_reviewed','Отчёт рассмотрен',
          case when $2='confirmed' then 'Администратор подтвердил отчёт по объекту.' else 'Администратор запросил уточнение по отчёту. Проверьте кабинет.' end,
          'report',$1::uuid,'/company/reports','company.report_reviewed:'||$1::text||':'||u.user_id::text,$3
        from company_deal_reports r join users u on u.company_id=r.company_id
        where r.report_id=$1 and u.role='company' and u.active=true
        on conflict (dedupe_key) do nothing`,[reportId,status,reviewedAt]);
      return { reportId: updated.rows[0].report_id, previousStatus, status: updated.rows[0].review_status, reviewedAt };
    });
  }

  async function registerVerifiedPayment({ reportId, amount, paymentDate, referenceCipher, referenceHash, actorSubject, createdAt }) {
    return withTransaction(async client => {
      const report=await client.query(
        "select report_id,lead_id,company_id,partner_id,payment_amount,contract_amount,review_status from company_deal_reports where report_id=$1 for update",[reportId]);
      if(!report.rowCount)return null;
      const r=report.rows[0];
      if(r.review_status!=="confirmed")return {conflict:true,reason:"REPORT_NOT_CONFIRMED"};
      const reportedAmount=Number(r.payment_amount||0);
      if(reportedAmount<=0)return {conflict:true,reason:"NO_REPORTED_PAYMENT"};
      const duplicateReference=await client.query(
        "select 1 from verified_payments where company_id=$1 and reference_hash=$2 limit 1",[r.company_id,referenceHash]);
      if(duplicateReference.rowCount)return {conflict:true,reason:"PAYMENT_REFERENCE_ALREADY_REGISTERED"};
      // A company report is a claim for a bounded amount. Multiple verified
      // installments may be entered against it, but their sum must not exceed
      // the immutable reported amount. The report row lock serializes this check.
      const priorReportPayments=await client.query(
        "select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id=$1",[reportId]);
      const alreadyVerified=Number(priorReportPayments.rows[0].total||0);
      if(toKopeks(alreadyVerified)+toKopeks(amount)>toKopeks(reportedAmount))
        return {conflict:true,reason:"VERIFIED_AMOUNT_EXCEEDS_REPORTED_PAYMENT"};
      const lead=await client.query("select status,contract_amount,paid_amount from leads where lead_id=$1 and company_id=$2 for update",[r.lead_id,r.company_id]);
      if(!lead.rowCount)return null;
      const approvedContract=Number(lead.rows[0].contract_amount||0);
      const approvedContractKopeks=toKopeks(approvedContract);
      if(approvedContractKopeks<=0||toKopeks(r.contract_amount||0)!==approvedContractKopeks)
        return {conflict:true,reason:"REPORT_CONTRACT_AMOUNT_MISMATCH"};
      const priorLeadPayments=await client.query(
        "select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id=$1",[r.lead_id]);
      const leadPaid=Number(priorLeadPayments.rows[0].total||0);
      if(toKopeks(leadPaid)+toKopeks(amount)>toKopeks(approvedContract))
        return {conflict:true,reason:"VERIFIED_AMOUNT_EXCEEDS_APPROVED_CONTRACT"};
      const inserted=await client.query(
        `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by,created_at)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         on conflict(company_id,reference_hash) do nothing returning payment_id`,
        [r.report_id,r.lead_id,r.company_id,r.partner_id,amount,paymentDate,referenceCipher,referenceHash,actorSubject,createdAt]);
      if(!inserted.rowCount)return {conflict:true,reason:"PAYMENT_REFERENCE_ALREADY_REGISTERED"};
      const total=fromKopeks(toKopeks(leadPaid)+toKopeks(amount));
      const contract=Number(lead.rows[0].contract_amount||0);
      await client.query("update leads set paid_amount=$1,updated_at=$2 where lead_id=$3",
        [total,createdAt,r.lead_id]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'payment.verified_registered','verified_payment',$2,$3::jsonb)",
        [actorSubject,inserted.rows[0].payment_id,JSON.stringify({reportId:r.report_id,leadId:r.lead_id,companyId:r.company_id,partnerId:r.partner_id,amount:Number(amount),paymentDate,totalPaid:total,fullPaymentVerified:toKopeks(contract)>0&&toKopeks(total)>=toKopeks(contract)})]);
      const commissionTerms=await client.query("select partner_id,contract_signed_at,customer_advance_required from deal_commission_terms where lead_id=$1",[r.lead_id]);
      if(commissionTerms.rowCount){
        const terms=commissionTerms.rows[0], required=Number(terms.customer_advance_required||0);
        const contractReached=milestoneReached(terms.contract_signed_at);
        const wasReady=contractReached&&toKopeks(leadPaid)>0&&toKopeks(leadPaid)>=toKopeks(required);
        const isReady=contractReached&&toKopeks(total)>0&&toKopeks(total)>=toKopeks(required);
        if(!wasReady&&isReady) await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'partner','commission.partner_first_payable','Доступна первая выплата комиссии',
            'Выполнены условия для первой выплаты по вашей рекомендации. Проверьте раздел комиссий в кабинете.',
            'commission',$1::uuid,'/partner/leads','commission.partner_first_payable:'||$1::text||':'||u.user_id::text,$2
          from users u join partners p on p.partner_id=u.partner_id and p.status='active'
          where u.partner_id=$3 and u.role='partner' and u.active=true
          on conflict (dedupe_key) do nothing`,[r.lead_id,createdAt,terms.partner_id]);
      }
      return {paymentId:inserted.rows[0].payment_id,leadId:r.lead_id,amount:Number(amount),paymentDate,totalPaid:total,leadStatus:lead.rows[0].status,fullPaymentVerified:toKopeks(contract)>0&&toKopeks(total)>=toKopeks(contract)};
    });
  }

  async function listAdminVerifiedPayments({limit=25,offset=0}={}) {
    const rows=await pool.query(`select payment_id,report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,created_by,created_at
      from verified_payments order by created_at desc limit $1 offset $2`,[limit,offset]);
    const count=await pool.query("select count(*)::int as total from verified_payments");
    return {items:rows.rows.map(r=>({paymentId:r.payment_id,reportId:r.report_id,leadId:r.lead_id,companyId:r.company_id,
      partnerId:r.partner_id,amount:Number(r.amount),paymentDate:r.payment_date,reference:decryptOrNull(r.reference_cipher),
      createdBy:r.created_by,createdAt:iso(r.created_at)})),total:count.rows[0].total};
  }

  async function listCompanyDealReports(companyId, { limit=25, offset=0 }={}) {
    const activeConsentScope = `and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
      and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
        and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')`;
    const rows=await pool.query(
      `select r.report_id,r.lead_id,r.contacted_at,r.estimate_amount,r.contract_amount,
       r.note_cipher,r.review_status,r.reviewed_at,r.review_note_cipher,r.created_at,l.city,l.object_type
       from company_deal_reports r join leads l on l.lead_id=r.lead_id
       where r.company_id=$1 ${activeConsentScope} order by r.created_at desc limit $2 offset $3`,
      [companyId,limit,offset]);
    const count=await pool.query(`select count(*)::int as total from company_deal_reports r join leads l on l.lead_id=r.lead_id
      where r.company_id=$1 ${activeConsentScope}`,[companyId]);
    return {items:rows.rows.map(row=>({
      reportId:row.report_id,leadId:row.lead_id,city:row.city,objectType:row.object_type,
      contactedAt:iso(row.contacted_at),estimateAmount:row.estimate_amount==null?null:Number(row.estimate_amount),
      contractAmount:row.contract_amount==null?null:Number(row.contract_amount),
      note:decryptOrNull(row.note_cipher),reviewStatus:row.review_status,reviewedAt:iso(row.reviewed_at),
      reviewNote:decryptOrNull(row.review_note_cipher),createdAt:iso(row.created_at)
    })),total:count.rows[0].total};
  }

  async function listAdminCompanyDealReports({ limit=25, offset=0, reviewStatus=null }={}) {
    const where=reviewStatus ? "where r.review_status=$1" : "";
    const args=reviewStatus ? [reviewStatus,limit,offset] : [limit,offset];
    const lim=reviewStatus ? "$2" : "$1", off=reviewStatus ? "$3" : "$2";
    const rows=await pool.query(
      `select r.report_id,r.lead_id,r.company_id,r.partner_id,r.contacted_at,r.estimate_amount,
       r.contract_amount,r.note_cipher,r.review_status,r.reviewed_by,r.reviewed_at,r.review_note_cipher,r.created_at,
       c.name_cipher as company_name_cipher,l.city,l.object_type
       from company_deal_reports r join companies c on c.company_id=r.company_id
       join leads l on l.lead_id=r.lead_id ${where}
       order by r.created_at desc limit ${lim} offset ${off}`,args);
    const count=await pool.query(`select count(*)::int as total from company_deal_reports r ${where}`,reviewStatus?[reviewStatus]:[]);
    return {items:rows.rows.map(row=>({
      reportId:row.report_id,leadId:row.lead_id,companyId:row.company_id,partnerId:row.partner_id,
      companyName:decryptOrNull(row.company_name_cipher),city:row.city,objectType:row.object_type,
      contactedAt:iso(row.contacted_at),estimateAmount:row.estimate_amount==null?null:Number(row.estimate_amount),
      contractAmount:row.contract_amount==null?null:Number(row.contract_amount),
      note:decryptOrNull(row.note_cipher),reviewStatus:row.review_status,reviewedBy:row.reviewed_by,reviewedAt:iso(row.reviewed_at),reviewNote:decryptOrNull(row.review_note_cipher),createdAt:iso(row.created_at)
    })),total:count.rows[0].total};
  }


  async function saveCommissionTerms(leadId, terms) {
    if(!await commissionSettlementSchemaReady())return {conflict:true,reason:"COMMISSION_SETTLEMENT_NOT_MIGRATED"};
    return withTransaction(async client => {
      const lead = await client.query("select partner_id,company_id,status from leads where lead_id=$1 for update",[leadId]);
      if (!lead.rowCount) return null;
      const partnerId=lead.rows[0].partner_id, companyId=terms.companyId;
      // The approved estimate is the contract amount and the only commission base.
      // Freeze terms after a company report or any old/new commission movement, never
      // because of customer payment events (which OBEKTIKA does not process).
      const locked=await client.query(
        `select 1 from commission_payments where lead_id=$1
         union all select 1 from company_commission_receipts where lead_id=$1
         union all select 1 from partner_commission_distributions where lead_id=$1
         union all select 1 from deal_commission_terms t where t.lead_id=$1 and (
            t.contract_signed_at is not null or t.object_accepted_at is not null
            or exists(select 1 from company_deal_reports r where r.lead_id=t.lead_id
              and (r.estimate_amount is not null or r.contract_amount is not null)))
         limit 1`,[leadId]);
      if(locked.rowCount)return {conflict:true,reason:"COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT"};
      if (lead.rows[0].status !== "approved") return {conflict:true,reason:"COMMISSION_TERMS_MUST_BE_LOCKED_BEFORE_TRANSFER"};
      if (!companyId) return {conflict:true,reason:"COMMISSION_COMPANY_REQUIRED"};
      const company=await client.query("select company_id from companies where company_id=$1 and status='active'",[companyId]);
      if (!company.rowCount) return {conflict:true,reason:"ACTIVE_COMPANY_NOT_FOUND"};
      if (lead.rows[0].company_id && lead.rows[0].company_id !== companyId) return {conflict:true,reason:"COMMISSION_COMPANY_MISMATCH"};
      const platformPercent=Number(terms.totalPoolPercent)-Number(terms.partnerPercent);
      const totalPoolAmount=percentOfMoney(terms.estimateAmount,terms.totalPoolPercent);
      const partnerAmount=percentOfMoney(terms.estimateAmount,terms.partnerPercent);
      const adminAmount=fromKopeks(toKopeks(totalPoolAmount)-toKopeks(partnerAmount));
      const saved=await client.query(
        `insert into deal_commission_terms
         (lead_id,partner_id,company_id,estimate_amount,total_pool_percent,partner_percent,admin_amount,partner_amount,customer_advance_required,contract_signed_at,object_accepted_at,confirmed_by,confirmed_at,updated_at)
         values($1,$2,$3,$4,$5,$6,$7,$8,0,null,null,$9,$10,$10)
         on conflict(lead_id) do update set company_id=excluded.company_id,estimate_amount=excluded.estimate_amount,
         total_pool_percent=excluded.total_pool_percent,partner_percent=excluded.partner_percent,
         admin_amount=excluded.admin_amount,partner_amount=excluded.partner_amount,customer_advance_required=0,
         contract_signed_at=null,object_accepted_at=null,
         confirmed_by=excluded.confirmed_by,confirmed_at=excluded.confirmed_at,updated_at=excluded.updated_at
         where deal_commission_terms.partner_id=excluded.partner_id returning *`,
        [leadId,partnerId,companyId,terms.estimateAmount,terms.totalPoolPercent,terms.partnerPercent,
         adminAmount,partnerAmount,terms.actorSubject,terms.confirmedAt]);
      if(!saved.rowCount)return {conflict:true,reason:"COMMISSION_PARTNER_MISMATCH"};
      await client.query("update leads set contract_amount=$1,updated_at=$2 where lead_id=$3",
        [terms.estimateAmount,terms.confirmedAt,leadId]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'commission.terms_saved','lead',$2,$3::jsonb)",
        [terms.actorSubject,leadId,JSON.stringify({estimateAmount:terms.estimateAmount,totalPoolPercent:terms.totalPoolPercent,platformPercent,partnerPercent:terms.partnerPercent,adminAmount,partnerAmount})]);
      return {leadId,estimateAmount:Number(saved.rows[0].estimate_amount),totalPoolPercent:Number(saved.rows[0].total_pool_percent),
        platformPercent:Number(saved.rows[0].platform_percent),partnerPercent:Number(saved.rows[0].partner_percent),
        adminAmount:Number(saved.rows[0].admin_amount),partnerAmount:Number(saved.rows[0].partner_amount),
        customerAdvanceRequired:0,contractSignedAt:null,objectAcceptedAt:null};
    });
  }
  async function recordCommissionMilestones(leadId, { contractSignedAt, objectAcceptedAt, actorSubject, recordedAt }) {
    return withTransaction(async client => {
      const lead = await client.query("select status,contract_amount from leads where lead_id=$1 for update",[leadId]);
      if (!lead.rowCount) return null;
      const termsResult = await client.query("select partner_id,contract_signed_at,object_accepted_at,customer_advance_required from deal_commission_terms where lead_id=$1 for update",[leadId]);
      if (!termsResult.rowCount) return { conflict:true, reason:"COMMISSION_TERMS_NOT_FOUND" };
      const terms=termsResult.rows[0];
      if (!["approved","transferred","in_progress","contract","closed","paid","reward_due"].includes(lead.rows[0].status))
        return { conflict:true, reason:"COMMISSION_MILESTONE_STATUS_INVALID" };
      const nextSigned=contractSignedAt || terms.contract_signed_at, nextAccepted=objectAcceptedAt || terms.object_accepted_at;
      if ((terms.contract_signed_at && nextSigned && iso(terms.contract_signed_at)!==iso(nextSigned)) ||
          (terms.object_accepted_at && nextAccepted && iso(terms.object_accepted_at)!==iso(nextAccepted)))
        return { conflict:true, reason:"COMMISSION_MILESTONE_ALREADY_RECORDED" };
      if (nextAccepted && !terms.contract_signed_at && !nextSigned)
        return { conflict:true, reason:"CONTRACT_SIGNATURE_REQUIRED_BEFORE_ACCEPTANCE" };
      if (nextAccepted && nextSigned && new Date(nextAccepted).getTime() < new Date(nextSigned).getTime())
        return { conflict:true, reason:"OBJECT_ACCEPTANCE_CANNOT_PRECEDE_CONTRACT" };
      if (nextSigned && !terms.contract_signed_at) {
        await client.query("update deal_commission_terms set contract_signed_at=$1,updated_at=$2 where lead_id=$3",[nextSigned,recordedAt,leadId]);
      }
      if (nextAccepted && !terms.object_accepted_at) {
        await client.query("update deal_commission_terms set object_accepted_at=$1,updated_at=$2 where lead_id=$3",[nextAccepted,recordedAt,leadId]);
      }
      const signed=milestoneReached(terms.contract_signed_at || nextSigned);
      const accepted=milestoneReached(terms.object_accepted_at || nextAccepted);
      const paidResult=await client.query("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id=$1",[leadId]);
      const customerPaid=Number(paidResult.rows[0].total||0), required=Number(terms.customer_advance_required||0);
      if (signed && toKopeks(customerPaid)>0 && toKopeks(customerPaid)>=toKopeks(required)) {
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'partner','commission.partner_first_payable','Доступна первая выплата комиссии',
            'Выполнены условия для первой выплаты по вашей рекомендации. Проверьте раздел комиссий в кабинете.',
            'commission',$1::uuid,'/partner/leads','commission.partner_first_payable:'||$1::text||':'||u.user_id::text,$2
          from users u join partners p on p.partner_id=u.partner_id and p.status='active'
          where u.partner_id=$3 and u.role='partner' and u.active=true
          on conflict (dedupe_key) do nothing`,[leadId,recordedAt,terms.partner_id]);
      }
      const contractAmount=Number(lead.rows[0].contract_amount||0);
      if (accepted && lead.rows[0].status==="paid" && toKopeks(contractAmount)>0 && toKopeks(customerPaid)>=toKopeks(contractAmount)) {
        const firstInstallment=await client.query("select 1 from commission_payments where lead_id=$1 and payment_kind='partner_first' limit 1",[leadId]);
        if(firstInstallment.rowCount) {
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'partner','commission.partner_second_payable','Доступна окончательная выплата комиссии',
            'Объект закрыт и полная оплата по основному договору подтверждена. Проверьте раздел комиссий в кабинете.',
            'commission',$1::uuid,'/partner/leads','commission.partner_second_payable:'||$1::text||':'||u.user_id::text,$2
          from users u join partners p on p.partner_id=u.partner_id and p.status='active'
          where u.partner_id=$3 and u.role='partner' and u.active=true
          on conflict (dedupe_key) do nothing`,[leadId,recordedAt,terms.partner_id]);
        }
      }
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'commission.milestones_recorded','lead',$2,$3::jsonb)",
        [actorSubject,leadId,JSON.stringify({contractSignedAt:nextSigned,objectAcceptedAt:nextAccepted})]);
      return {leadId,contractSignedAt:iso(terms.contract_signed_at || nextSigned),objectAcceptedAt:iso(terms.object_accepted_at || nextAccepted)};
    });
  }

  async function recordCompanyCommissionReceipt({leadId,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt}) {
    if(!await commissionSettlementSchemaReady())return {conflict:true,reason:"COMMISSION_SETTLEMENT_NOT_MIGRATED"};
    return withTransaction(async client=>{
      const lead=await client.query("select company_id from leads where lead_id=$1 for update",[leadId]);
      if(!lead.rowCount)return null;
      if(!lead.rows[0].company_id)return {conflict:true,reason:"COMMISSION_COMPANY_NOT_ASSIGNED"};
      const terms=await client.query("select estimate_amount,total_pool_percent from deal_commission_terms where lead_id=$1 for update",[leadId]);
      if(!terms.rowCount)return null;
      const legacy=await client.query("select 1 from commission_payments where lead_id=$1 limit 1",[leadId]);
      if(legacy.rowCount)return {conflict:true,reason:"LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION"};
      const poolDue=percentOfMoney(terms.rows[0].estimate_amount,terms.rows[0].total_pool_percent);
      const prior=await client.query("select coalesce(sum(amount),0)::numeric(14,2) total from company_commission_receipts where lead_id=$1",[leadId]);
      const received=Number(prior.rows[0].total||0);
      if(toKopeks(received)+toKopeks(amount)>toKopeks(poolDue))
        return {conflict:true,reason:"COMMISSION_RECEIPTS_EXCEED_POOL"};
      const inserted=await client.query(
        `insert into company_commission_receipts(lead_id,company_id,amount,payment_date,reference_cipher,reference_hash,recorded_by,recorded_at)
         values($1,$2,$3,$4,$5,$6,$7,$8) on conflict do nothing returning receipt_id`,
        [leadId,lead.rows[0].company_id,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt]);
      if(!inserted.rowCount)return {conflict:true,reason:"COMMISSION_RECEIPT_REFERENCE_ALREADY_REGISTERED"};
      return {receiptId:inserted.rows[0].receipt_id,leadId,companyId:lead.rows[0].company_id,amount,paymentDate,
        totalReceived:sumMoney([received,amount]),poolDue,poolOutstanding:fromKopeks(Math.max(0,toKopeks(poolDue)-toKopeks(received)-toKopeks(amount)))};
    });
  }

  async function recordPartnerCommissionDistribution({leadId,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt}) {
    if(!await commissionSettlementSchemaReady())return {conflict:true,reason:"COMMISSION_SETTLEMENT_NOT_MIGRATED"};
    return withTransaction(async client=>{
      const lead=await client.query("select lead_id from leads where lead_id=$1 for update",[leadId]);
      if(!lead.rowCount)return null;
      const terms=await client.query("select partner_id,partner_amount from deal_commission_terms where lead_id=$1 for update",[leadId]);
      if(!terms.rowCount)return null;
      const legacy=await client.query("select 1 from commission_payments where lead_id=$1 limit 1",[leadId]);
      if(legacy.rowCount)return {conflict:true,reason:"LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION"};
      const receipts=await client.query("select coalesce(sum(amount),0)::numeric(14,2) total from company_commission_receipts where lead_id=$1",[leadId]);
      const distributions=await client.query("select coalesce(sum(amount),0)::numeric(14,2) total from partner_commission_distributions where lead_id=$1",[leadId]);
      const received=Number(receipts.rows[0].total||0), distributed=Number(distributions.rows[0].total||0);
      if(toKopeks(distributed)+toKopeks(amount)>toKopeks(terms.rows[0].partner_amount))
        return {conflict:true,reason:"PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT"};
      if(toKopeks(distributed)+toKopeks(amount)>toKopeks(received))
        return {conflict:true,reason:"PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION"};
      const inserted=await client.query(
        `insert into partner_commission_distributions(lead_id,partner_id,amount,payment_date,reference_cipher,reference_hash,recorded_by,recorded_at)
         values($1,$2,$3,$4,$5,$6,$7,$8) on conflict do nothing returning distribution_id`,
        [leadId,terms.rows[0].partner_id,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt]);
      if(!inserted.rowCount)return {conflict:true,reason:"PARTNER_DISTRIBUTION_REFERENCE_ALREADY_REGISTERED"};
      await client.query(`insert into user_notifications
        (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
        select u.user_id,'partner','commission.partner_distribution_recorded','Комиссия перечислена',
          'OBEKTIKA зафиксировала фактическую выплату вашей комиссии по рекомендации.',
          'lead',$1::uuid,'/partner.html',
          'commission.partner_distribution_recorded:'||$2::text||':'||u.user_id::text,$3::timestamptz
        from users u join partners p on p.partner_id=u.partner_id and p.status='active'
        where u.role='partner' and u.active=true and u.partner_id=$4
        on conflict (dedupe_key) do nothing`,
        [leadId,inserted.rows[0].distribution_id,recordedAt,terms.rows[0].partner_id]);
      return {distributionId:inserted.rows[0].distribution_id,leadId,partnerId:terms.rows[0].partner_id,amount,paymentDate,
        totalDistributed:sumMoney([distributed,amount]),partnerEntitlement:Number(terms.rows[0].partner_amount),
        companyCommissionReceived:received};
    });
  }

  async function listAdminCommissionSettlements() {
    if(!await commissionSettlementSchemaReady())return {available:false,settlements:[]};
    const result=await pool.query(`select b.*,l.city,l.object_type,l.status as lead_status,
      p.name_cipher partner_name_cipher,c.name_cipher company_name_cipher
      from company_commission_balance_by_lead b
      join leads l on l.lead_id=b.lead_id
      join partners p on p.partner_id=b.partner_id
      left join companies c on c.company_id=b.company_id
      order by l.created_at desc`);
    return {available:true,settlements:result.rows.map(row=>({
      leadId:row.lead_id,companyId:row.company_id,partnerId:row.partner_id,
      city:row.city,objectType:row.object_type,leadStatus:row.lead_status,
      partnerName:decryptOrNull(row.partner_name_cipher),companyName:decryptOrNull(row.company_name_cipher),
      estimateAmount:Number(row.estimate_amount),poolPercent:Number(row.total_pool_percent),
      poolDue:Number(row.pool_due),poolReceived:Number(row.pool_received),poolOutstanding:Number(row.pool_outstanding),
      partnerEntitlement:Number(row.partner_amount),partnerDistributed:Number(row.partner_distributed),
      partnerRemaining:Number(row.partner_remaining),platformRetainedFromReceived:Number(row.platform_retained_from_received),legacyHistory:Boolean(row.legacy_history)
    }))};
  }

  async function recordCommissionPayment({leadId,kind,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt}) {
    return withTransaction(async client=>{
      // Serialize term edits and payouts on the same lead row, always locking lead before terms.
      const leadLock=await client.query("select lead_id from leads where lead_id=$1 for update",[leadId]);
      if(!leadLock.rowCount)return null;
      const t=await client.query("select * from deal_commission_terms where lead_id=$1 for update",[leadId]);
      if(!t.rowCount)return null;
      const terms=t.rows[0];
      const verified=await client.query("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id=$1",[leadId]);
      const customerPaid=Number(verified.rows[0].total||0);
      const advanceReady=milestoneReached(terms.contract_signed_at)&&toKopeks(customerPaid)>0&&toKopeks(customerPaid)>=toKopeks(terms.customer_advance_required||0);
      const lead=await client.query("select status,contract_amount from leads where lead_id=$1",[leadId]);
      const contract=Number(lead.rows[0]?.contract_amount||0);
      const closeoutReady=lead.rows[0]?.status==="paid"&&toKopeks(contract)>0&&toKopeks(customerPaid)>=toKopeks(contract);
      let expected=0,eligible=false;
      if(kind==="admin_single"){expected=Number(terms.admin_amount);eligible=advanceReady;}
      if(kind==="partner_first"){expected=halfMoney(terms.partner_amount);eligible=advanceReady;}
      if(kind==="partner_second"){
        const firstInstallment=await client.query("select 1 from commission_payments where lead_id=$1 and payment_kind='partner_first' limit 1",[leadId]);
        if(!firstInstallment.rowCount)return {conflict:true,reason:"PARTNER_FIRST_INSTALLMENT_REQUIRED"};
        expected=fromKopeks(toKopeks(terms.partner_amount)-toKopeks(halfMoney(terms.partner_amount)));
        eligible=milestoneReached(terms.object_accepted_at)&&closeoutReady;
      }
      if(!eligible)return {conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"};
      if(toKopeks(amount)!==toKopeks(expected))return {conflict:true,reason:"COMMISSION_PAYMENT_AMOUNT_MISMATCH"};
      const inserted=await client.query(
        `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by,recorded_at)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9) on conflict do nothing returning commission_payment_id`,
        [leadId,terms.partner_id,kind,amount,paymentDate,referenceCipher,referenceHash,actorSubject,recordedAt]);
      if(!inserted.rowCount){
        const sameInstallment=await client.query(
          "select 1 from commission_payments where lead_id=$1 and payment_kind=$2 limit 1",[leadId,kind]);
        return {conflict:true,reason:sameInstallment.rowCount?"COMMISSION_PAYMENT_ALREADY_RECORDED":"PAYMENT_REFERENCE_ALREADY_REGISTERED"};
      }
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values($1,'commission.payment_recorded','commission_payment',$2,$3::jsonb)",
        [actorSubject,inserted.rows[0].commission_payment_id,JSON.stringify({leadId,kind,amount,paymentDate})]);
      if (kind === "partner_first" || kind === "partner_second") {
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'partner','commission.payment_recorded','Выплата комиссии зафиксирована',
            case when $2='partner_first' then 'В кабинете отражена первая выплата по вашей рекомендации.'
                 else 'В кабинете отражена окончательная выплата по вашей рекомендации.' end,
            'commission',$1::uuid,'/partner/leads',
            'commission.payment_recorded:'||$1::text||':'||$2||':'||u.user_id::text,$3
          from users u join partners p on p.partner_id=u.partner_id and p.status='active'
          where u.partner_id=$4 and u.role='partner' and u.active=true
          on conflict (dedupe_key) do nothing`,[leadId,kind,recordedAt,terms.partner_id]);
      }
      if(kind==="partner_first"&&milestoneReached(terms.object_accepted_at)&&closeoutReady){
        await client.query(`insert into user_notifications
          (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
          select u.user_id,'partner','commission.partner_second_payable','Доступна окончательная выплата комиссии',
            'Объект закрыт и полная оплата по основному договору подтверждена. Проверьте раздел комиссий в кабинете.',
            'commission',$1::uuid,'/partner/leads','commission.partner_second_payable:'||$1::text||':'||u.user_id::text,$2
          from users u join partners p on p.partner_id=u.partner_id and p.status='active'
          where u.partner_id=$3 and u.role='partner' and u.active=true
          on conflict (dedupe_key) do nothing`,[leadId,recordedAt,terms.partner_id]);
      }
      return {paymentId:inserted.rows[0].commission_payment_id,leadId,paymentKind:kind,amount,paymentDate,recordedAt};
    });
  }

  async function listAdminCommission() {
    const rows=await pool.query(`select t.*,l.city,l.object_type,l.status as lead_status,l.contract_amount,p.name_cipher partner_name_cipher,c.name_cipher company_name_cipher,
      coalesce(v.total,0)::numeric(14,2) customer_paid,
      coalesce(r.reported_total,0)::numeric(14,2) reported_customer_payment,
      coalesce(r.report_count,0)::int customer_report_count,
      coalesce(r.pending_reported_total,0)::numeric(14,2) pending_reported_total,
      coalesce(r.pending_report_count,0)::int pending_report_count,
      coalesce(r.confirmed_reported_total,0)::numeric(14,2) confirmed_reported_total,
      coalesce(r.confirmed_report_count,0)::int confirmed_report_count,
      coalesce(r.disputed_reported_total,0)::numeric(14,2) disputed_reported_total,
      coalesce(r.disputed_report_count,0)::int disputed_report_count
      from deal_commission_terms t join leads l on l.lead_id=t.lead_id join partners p on p.partner_id=t.partner_id
      left join companies c on c.company_id=t.company_id
      left join (select lead_id,sum(amount) total from verified_payments group by lead_id) v on v.lead_id=t.lead_id
      left join (select lead_id,
        sum(coalesce(payment_amount,0)) reported_total,count(*)::int report_count,
        sum(coalesce(payment_amount,0)) filter (where review_status='pending_review') pending_reported_total,
        count(*) filter (where review_status='pending_review')::int pending_report_count,
        sum(coalesce(payment_amount,0)) filter (where review_status='confirmed') confirmed_reported_total,
        count(*) filter (where review_status='confirmed')::int confirmed_report_count,
        sum(coalesce(payment_amount,0)) filter (where review_status='disputed') disputed_reported_total,
        count(*) filter (where review_status='disputed')::int disputed_report_count
        from company_deal_reports group by lead_id) r on r.lead_id=t.lead_id
      order by t.updated_at desc`);
    const pays=await pool.query("select lead_id,payment_kind,amount,payment_date,reference_cipher,recorded_by,recorded_at from commission_payments order by recorded_at");
    const customerPays=await pool.query("select payment_id,report_id,lead_id,company_id,amount,payment_date,reference_cipher,created_by,created_at from verified_payments order by payment_date,created_at");
    const byLead={},customerByLead={};
    for(const p of pays.rows){(byLead[p.lead_id] ||= []).push({kind:p.payment_kind,amount:Number(p.amount),paymentDate:p.payment_date,reference:decryptOrNull(p.reference_cipher),recordedBy:p.recorded_by,recordedAt:iso(p.recorded_at)});}
    for(const p of customerPays.rows){(customerByLead[p.lead_id] ||= []).push({paymentId:p.payment_id,reportId:p.report_id,companyId:p.company_id,amount:Number(p.amount),paymentDate:p.payment_date,reference:decryptOrNull(p.reference_cipher),recordedBy:p.created_by,recordedAt:iso(p.created_at)});}
    return {items:rows.rows.map(t=>{
      const payments=byLead[t.lead_id]||[];
      const customerPaid=Number(t.customer_paid||0),reportedCustomerPaymentAmount=Number(t.reported_customer_payment||0);
      const contractAmount=Number(t.contract_amount||0),estimateAmount=Number(t.estimate_amount||0);
      const totalPoolPercent=Number(t.total_pool_percent||0),adminExpected=Number(t.admin_amount||0),partnerExpected=Number(t.partner_amount||0);
      const adminPaid=sumMoney(payments.filter(p=>p.kind==="admin_single").map(p=>p.amount));
      const partnerPaid=sumMoney(payments.filter(p=>p.kind==="partner_first"||p.kind==="partner_second").map(p=>p.amount));
      const advanceReady=milestoneReached(t.contract_signed_at)&&toKopeks(customerPaid)>0&&toKopeks(customerPaid)>=toKopeks(t.customer_advance_required||0);
      const closeoutReady=t.lead_status==="paid"&&milestoneReached(t.object_accepted_at)&&toKopeks(contractAmount)>0&&toKopeks(customerPaid)>=toKopeks(contractAmount);
      // The final partner tranche is not accrued/payable until the first tranche
      // has actually been recorded for this deal and partner.
      const firstPartnerInstallmentRecorded=payments.some(p=>p.kind==="partner_first");
      const secondPartnerInstallmentReady=closeoutReady&&firstPartnerInstallmentRecorded;
      const accruedAdmin=advanceReady?adminExpected:0;
      const firstPartnerAmount=halfMoney(partnerExpected);
      const accruedPartner=(advanceReady?firstPartnerAmount:0)
        +(secondPartnerInstallmentReady?fromKopeks(toKopeks(partnerExpected)-toKopeks(firstPartnerAmount)):0);
      const totalPoolAmount=percentOfMoney(estimateAmount,totalPoolPercent);
      const pendingReported=Number(t.pending_reported_total||0);
      const confirmedReported=Number(t.confirmed_reported_total||0);
      const disputedReported=Number(t.disputed_reported_total||0);
      const confirmedNotVerified=fromKopeks(Math.max(0,toKopeks(confirmedReported)-toKopeks(customerPaid)));
      const unverifiedReported=sumMoney([pendingReported,disputedReported,confirmedNotVerified]);
      const reconciliation={
        adminPayoutAboveAccrued:toKopeks(adminPaid)>toKopeks(accruedAdmin),
        partnerPayoutAboveAccrued:toKopeks(partnerPaid)>toKopeks(accruedPartner),
        adminPayoutAboveTerms:toKopeks(adminPaid)>toKopeks(adminExpected),
        partnerPayoutAboveTerms:toKopeks(partnerPaid)>toKopeks(partnerExpected),
        customerVerifiedAboveReported:toKopeks(customerPaid)>toKopeks(reportedCustomerPaymentAmount),
        customerVerifiedAboveConfirmedReports:toKopeks(customerPaid)>toKopeks(confirmedReported),
        customerReportedAboveContract:toKopeks(contractAmount)>0&&toKopeks(reportedCustomerPaymentAmount)>toKopeks(contractAmount),
        customerVerifiedAboveContract:toKopeks(contractAmount)>0&&toKopeks(customerPaid)>toKopeks(contractAmount),
        commissionPayoutAbovePool:toKopeks(adminPaid)+toKopeks(partnerPaid)>toKopeks(totalPoolAmount)
      };
      return {leadId:t.lead_id,partnerId:t.partner_id,partnerName:decryptOrNull(t.partner_name_cipher),companyId:t.company_id,companyName:decryptOrNull(t.company_name_cipher)||"Компания не указана",city:t.city,objectType:t.object_type,
        leadStatus:t.lead_status,estimateAmount,totalPoolPercent,platformPercent:Number(t.platform_percent),partnerPercent:Number(t.partner_percent),
        adminAmount:adminExpected,partnerAmount:partnerExpected,customerAdvanceRequired:Number(t.customer_advance_required),
        customerPaid,reportedCustomerPaymentAmount,customerReportCount:Number(t.customer_report_count||0),
        reportedByStatus:{
          pendingReview:{amount:pendingReported,count:Number(t.pending_report_count||0)},
          confirmed:{amount:confirmedReported,count:Number(t.confirmed_report_count||0)},
          disputed:{amount:disputedReported,count:Number(t.disputed_report_count||0)}
        },
        confirmedReportedNotVerifiedAmount:confirmedNotVerified,
        customerVerifiedAboveConfirmedReportsAmount:fromKopeks(Math.max(0,toKopeks(customerPaid)-toKopeks(confirmedReported))),
        unverifiedReportedCustomerPaymentAmount:unverifiedReported,contractAmount,
        contractSignedAt:iso(t.contract_signed_at),objectAcceptedAt:iso(t.object_accepted_at),
        eligibility:{admin_single:advanceReady,partner_first:advanceReady,partner_second:secondPartnerInstallmentReady},
        accruedAmounts:{admin:accruedAdmin,partner:accruedPartner},
        paidAmounts:{admin:adminPaid,partner:partnerPaid},
        remainingPayableAmounts:{admin:fromKopeks(Math.max(0,toKopeks(accruedAdmin)-toKopeks(adminPaid))),partner:fromKopeks(Math.max(0,toKopeks(accruedPartner)-toKopeks(partnerPaid)))},
        notYetAccruedAmounts:{admin:fromKopeks(Math.max(0,toKopeks(adminExpected)-toKopeks(accruedAdmin))),partner:fromKopeks(Math.max(0,toKopeks(partnerExpected)-toKopeks(accruedPartner)))},
        expectedAmounts:{admin:adminExpected,partner:partnerExpected,totalPool:totalPoolAmount},
        reconciliation:{...reconciliation,hasDiscrepancy:Object.values(reconciliation).some(Boolean)},
        customerPayments:customerByLead[t.lead_id]||[],payments};
    })};
  }

  async function reconcilePartnerCommissionNotifications() {
    // The old first/second tranche notifications depended on customer payment gates.
    // They are retired; a new notification is created only when OBEKTIKA records an
    // actual partner distribution in partner_commission_distributions.
    return {created:0};
  }
  async function getPartnerCommission(partnerId) {
    const readiness=await commissionSettlementSchemaReady();
    const rows=await pool.query(`select t.lead_id,t.estimate_amount,t.partner_amount,l.city,l.object_type,
      exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history,
      ${readiness? "exists(select 1 from company_commission_receipts cr where cr.lead_id=t.lead_id)":"false"} as platform_received
      from deal_commission_terms t join leads l on l.lead_id=t.lead_id
      where t.partner_id=$1 order by t.updated_at desc`,[partnerId]);
    const legacyPayments=await pool.query(
      "select lead_id,coalesce(sum(amount),0)::numeric(14,2) amount,max(payment_date) last_payment_date from commission_payments where partner_id=$1 and payment_kind in ('partner_first','partner_second') group by lead_id",
      [partnerId]);
    const legacyByLead=new Map(legacyPayments.rows.map(row=>[row.lead_id,{amount:Number(row.amount||0),date:dateOnly(row.last_payment_date)}]));
    let newPaymentsByLead=new Map();
    if(readiness){
      const payments=await pool.query(
        "select lead_id,coalesce(sum(amount),0)::numeric(14,2) amount,max(payment_date) last_payment_date from partner_commission_distributions where partner_id=$1 group by lead_id",
        [partnerId]);
      newPaymentsByLead=new Map(payments.rows.map(row=>[row.lead_id,{amount:Number(row.amount||0),date:dateOnly(row.last_payment_date)}]));
    }
    return rows.rows.map(row=>{
      const legacy=Boolean(row.legacy_history);
      const payment=legacy?legacyByLead.get(row.lead_id):newPaymentsByLead.get(row.lead_id);
      const paidAmount=payment?.amount||0;
      const entitlement=Number(row.partner_amount||0);
      return {
        leadId:row.lead_id,city:row.city,objectType:row.object_type,
        estimateAmount:Number(row.estimate_amount),partnerCommission:entitlement,
        paidAmount,remainingAmount:fromKopeks(Math.max(0,toKopeks(entitlement)-toKopeks(paidAmount))),
        lastPaymentDate:payment?.date||null,legacyHistory:legacy,
        platformReceived:readiness&&!legacy&&Boolean(row.platform_received),
        settlementAvailable:readiness&&!legacy,
        payoutStatus:legacy?"historical":!readiness?"migration_pending":paidAmount>=entitlement?"paid":paidAmount>0?"partially_paid":row.platform_received?"awaiting_distribution":"awaiting_company_receipt"
      };
    });
  }


  async function getAccountByEmailHash(emailHash) {
    const result = await pool.query(
      "select user_id,case when email_hash=$1 then email_hash else pending_email_hash end as email_hash,case when email_hash=$1 then email_verified_at else null end as email_verified_at from users where email_hash=$1 or pending_email_hash=$1 limit 1",
      [emailHash]
    );
    if (!result.rowCount) return null;
    const row = result.rows[0];
    return { userId: row.user_id, emailHash: row.email_hash, emailVerifiedAt: iso(row.email_verified_at) };
  }

  async function setPendingAccountEmail(userId, emailHash, emailCipher) {
    return withTransaction(async client => {
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [emailHash]);
      const current = await client.query("select email_hash from users where user_id=$1 for update", [userId]);
      if (!current.rowCount) return { notFound: true };
      const conflict = await client.query(
        "select user_id from users where user_id<>$1 and (login_hash=$2 or email_hash=$2 or pending_email_hash=$2) limit 1",
        [userId,emailHash]
      );
      if (conflict.rowCount) return { conflict: true };
      if (current.rows[0].email_hash !== emailHash) {
        const applicationConflict = await client.query(
          "select application_id from partner_applications where email_hash=$1 and status in ('pending_review','approved') limit 1",
          [emailHash]
        );
        if (applicationConflict.rowCount) return { conflict: true };
      }
      const updated = await client.query(
        "update users set pending_email_hash=$2,pending_email_cipher=$3 where user_id=$1 returning user_id",
        [userId,emailHash,emailCipher]
      );
      return updated.rowCount ? { updated: true } : { notFound: true };
    });
  }

  async function createAuthEmailToken(record) {
    return withTransaction(async client => {
      const account = await client.query(
        "select email_hash,pending_email_hash from users where user_id=$1 for update",
        [record.userId]
      );
      if (!account.rowCount) return { notFound: true };
      const row = account.rows[0];
      if (row.email_hash !== record.emailHash && row.pending_email_hash !== record.emailHash) return { emailMismatch: true };
      await client.query(
        "update auth_email_tokens set consumed_at=$3 where user_id=$1 and purpose=$2 and consumed_at is null",
        [record.userId,record.purpose,record.createdAt]
      );
      const token = await client.query(
        `insert into auth_email_tokens(user_id,email_hash,token_hash,purpose,created_at,expires_at)
         values ($1,$2,$3,$4,$5,$6) returning token_id`,
        [record.userId,record.emailHash,record.tokenHash,record.purpose,record.createdAt,record.expiresAt]
      );
      const outbox = await client.query(
        `insert into transactional_email_outbox(user_id,recipient_cipher,subject_cipher,text_cipher,html_cipher,purpose,status,created_at)
         values ($1,$2,$3,$4,$5,$6,'pending',$7) returning outbox_id`,
        [record.userId,record.recipientCipher,record.subjectCipher,record.textCipher,record.htmlCipher || null,record.purpose,record.createdAt]
      );
      return { tokenId: token.rows[0].token_id, outboxId: outbox.rows[0].outbox_id };
    });
  }

  async function markAuthEmailOutboxSent(outboxId, providerMessageId, sentAt=clock()) {
    const result = await pool.query(
      "update transactional_email_outbox set status='sent',attempts=attempts+1,provider_message_id=$2,sent_at=$3,last_error_code=null where outbox_id=$1 and status in ('pending','failed') returning outbox_id",
      [outboxId,providerMessageId,sentAt]
    );
    return result.rowCount > 0;
  }

  async function markAuthEmailOutboxFailed(outboxId, errorCode) {
    const safeCode = String(errorCode || "EMAIL_DELIVERY_FAILED").replace(/[^A-Z0-9_]/gi,"").slice(0,80) || "EMAIL_DELIVERY_FAILED";
    const result = await pool.query(
      "update transactional_email_outbox set status='failed',attempts=attempts+1,last_error_code=$2 where outbox_id=$1 and status in ('pending','failed') returning outbox_id",
      [outboxId,safeCode]
    );
    return result.rowCount > 0;
  }

  async function consumeAuthEmailToken(tokenHash, purpose, consumedAt, passwordHash=null) {
    return withTransaction(async client => {
      // Keep the global lock order consistent with setPendingAccountEmail:
      // acquire the email advisory lock before locking the token/user rows.
      // Reading the immutable token email hash first is intentionally non-locking;
      // the token is revalidated under row locks immediately after the advisory lock.
      const candidate = await client.query(
        `select email_hash from auth_email_tokens
         where token_hash=$1 and purpose=$2 and consumed_at is null and expires_at>$3
         limit 1`,
        [tokenHash,purpose,consumedAt]
      );
      if (!candidate.rowCount) return { invalid: true };
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [candidate.rows[0].email_hash]);
      const selected = await client.query(
        `select t.token_id,t.user_id,t.email_hash,t.expires_at,u.email_hash as current_email_hash,
          u.email_cipher,u.pending_email_hash,u.pending_email_cipher,u.email_verified_at
         from auth_email_tokens t join users u on u.user_id=t.user_id
         where t.token_hash=$1 and t.purpose=$2 and t.consumed_at is null and t.expires_at>$3
         for update of t,u`,
        [tokenHash,purpose,consumedAt]
      );
      if (!selected.rowCount) return { invalid: true };
      const row = selected.rows[0];
      if (purpose === "verify_email") {
        const isPending = row.pending_email_hash === row.email_hash;
        if (!isPending && row.current_email_hash !== row.email_hash) return { invalid: true };
        const cipher = isPending ? row.pending_email_cipher : row.email_cipher;
        const conflict = await client.query(
          "select user_id from users where user_id<>$1 and (login_hash=$2 or email_hash=$2 or pending_email_hash=$2) limit 1",
          [row.user_id,row.email_hash]
        );
        if (conflict.rowCount) return { conflict: true };
        await client.query(
          `update users set login_hash=$2,login_cipher=$3,email_hash=$2,email_cipher=$3,email_verified_at=$4,
             pending_email_hash=null,pending_email_cipher=null
           where user_id=$1`,
          [row.user_id,row.email_hash,cipher,consumedAt]
        );
        await client.query(
          "update auth_email_tokens set consumed_at=$2 where user_id=$1 and purpose='verify_email' and email_hash=$3 and consumed_at is null",
          [row.user_id,consumedAt,row.email_hash]
        );
        return { verified: true, userId: row.user_id };
      }
      if (purpose === "password_reset") {
        if (!row.current_email_hash || row.current_email_hash !== row.email_hash || !row.email_verified_at || !passwordHash) return { invalid: true };
        await client.query(
          "update users set password_hash=$2,token_version=token_version+1 where user_id=$1",
          [row.user_id,passwordHash]
        );
        await client.query("update auth_sessions set revoked_at=$2 where user_id=$1 and revoked_at is null",[row.user_id,consumedAt]);
        await client.query(
          "update auth_email_tokens set consumed_at=$2 where user_id=$1 and purpose='password_reset' and consumed_at is null",
          [row.user_id,consumedAt]
        );
        return { passwordReset: true, userId: row.user_id };
      }
      return { invalid: true };
    });
  }

  async function createDocumentUploadIntent(record) {
    return withTransaction(async client => {
      let partnerId = record.partnerId || null;
      let companyId = record.companyId || null;
      const partnerCategories = new Set(["partner_source_material"]);
      const companyCategories = new Set([
        "company_estimate","customer_company_contract","partner_company_contract",
        "acceptance_act","company_registration","representative_authority","platform_company_contract"
      ]);
      if (record.actorRole === "partner" && !partnerCategories.has(record.category)) return { forbidden: true };
      if (record.actorRole === "company" && !companyCategories.has(record.category)) return { forbidden: true };
      if (!["partner","company"].includes(record.actorRole)) return { forbidden: true };
      // Lock company before lead, matching lead-assignment transaction lock order.
      // This closes the verification-status TOCTOU gap without introducing a lock cycle.
      if (record.actorRole === "company") {
        const company = await client.query(
          "select company_id,status,representative_verification_status from companies where company_id=$1 for share",
          [record.companyId]
        );
        if (!company.rowCount || company.rows[0].status !== "active") return { notFound: true };
        if (record.leadId && company.rows[0].representative_verification_status !== "verified")
          return { forbidden: true };
      }

      if (record.leadId) {
        const leadResult = await client.query(
          "select lead_id,partner_id,company_id from leads where lead_id=$1 for share",
          [record.leadId]
        );
        const lead = leadResult.rows[0];
        if (!lead) return { notFound: true };
        if (record.actorRole === "partner" && lead.partner_id !== record.partnerId) return { forbidden: true };
        if (record.actorRole === "company" && lead.company_id !== record.companyId) return { forbidden: true };
        const processingConsent = await client.query(
          "select consent_id from consent_records where lead_id=$1 and purpose='client_processing' and status='active' limit 1 for share",
          [record.leadId]
        );
        if (!processingConsent.rowCount) return { consentRevoked: true };
        if (record.actorRole === "company") {
          const transferConsent = await client.query(
            "select consent_id from consent_records where lead_id=$1 and purpose='company_transfer' and company_id=$2 and status='active' and verification_method='email_otp' limit 1 for share",
            [record.leadId,record.companyId]
          );
          if (!transferConsent.rowCount) return { consentRevoked: true };
        }
        partnerId = lead.partner_id;
        // Partner source material is shared with the company assigned to this lead.
        // Persist the assignment from the locked lead row; never trust a client-supplied company ID.
        if (record.actorRole === "partner") companyId = lead.company_id;
      } else if (record.actorRole !== "company" ||
          !["company_registration","representative_authority","platform_company_contract"].includes(record.category) || !record.companyId) {
        return { forbidden: true };
      }

      if (record.actorRole === "partner" && (!record.leadId || record.category !== "partner_source_material"))
        return { forbidden: true };
      if (record.actorRole === "company" && !record.companyId) return { forbidden: true };

      await client.query(
        `insert into documents(document_id,lead_id,partner_id,company_id,category,audience,title,created_by,created_at)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [record.documentId,record.leadId || null,partnerId,companyId,record.category,
         record.audience,record.title || null,record.actorUserId,record.createdAt]
      );
      await client.query(
        `insert into document_versions(document_version_id,document_id,version_number,storage_key,
          original_filename,detected_mime_type,byte_size,upload_status,scan_status,review_status,uploaded_by,created_at,upload_expires_at)
         values($1,$2,1,$3,$4,$5,$6,'pending_upload','pending','pending_review',$7,$8,$9)`,
        [record.versionId,record.documentId,record.storageKey,record.filename,record.contentType,
         record.contentLength,record.actorUserId,record.createdAt,record.uploadExpiresAt]
      );
      const details = JSON.stringify({ category: record.category, audience: record.audience, versionNumber: 1 });
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,null,$2,'document.created',$3::jsonb,$4),
               ($1,$5,$2,'upload.intent_created',$3::jsonb,$4)`,
        [record.documentId,record.actorUserId,details,record.createdAt,record.versionId]
      );
      return { created: true, documentId: record.documentId, versionId: record.versionId };
    });
  }

  async function getDocumentUploadIntent({documentId,versionId,actorRole,tenantId,userId}={}) {
    if (!["partner","company"].includes(actorRole)) return null;
    const tenantColumn = actorRole === "partner" ? "d.partner_id" : "d.company_id";
    const categoryClause = actorRole === "partner"
      ? "d.category='partner_source_material' and d.lead_id is not null and exists(select 1 from leads l where l.lead_id=d.lead_id and l.partner_id=$3 and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active'))"
      : "d.category in ('company_estimate','customer_company_contract','partner_company_contract','acceptance_act','company_registration','representative_authority','platform_company_contract') and (d.lead_id is null or exists(select 1 from leads l where l.lead_id=d.lead_id and l.company_id=$3 and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active') and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer' and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')))";
    const result = await pool.query(
      `select d.document_id,d.lead_id,d.partner_id,d.company_id,d.category,
              v.document_version_id,v.storage_key,v.original_filename,v.detected_mime_type,v.byte_size,
              v.upload_status,v.uploaded_by,v.scan_status,v.review_status
       from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$1 and v.document_version_id=$2 and ${tenantColumn}=$3
         and v.uploaded_by=$4 and v.upload_status in ('pending_upload','quarantined','available')
         and (v.upload_status <> 'pending_upload' or v.upload_expires_at is null or v.upload_expires_at > now() - interval '15 minutes')
         and d.deleted_at is null and ${categoryClause}
       limit 1`,
      [documentId,versionId,tenantId,userId]
    );
    const row=result.rows[0];
    if(!row)return null;
    return {
      documentId:row.document_id,versionId:row.document_version_id,leadId:row.lead_id,
      partnerId:row.partner_id,companyId:row.company_id,category:row.category,
      objectKey:row.storage_key,filename:row.original_filename,contentType:row.detected_mime_type,
      contentLength:Number(row.byte_size),uploadStatus:row.upload_status,
      scanStatus:row.scan_status,reviewStatus:row.review_status
    };
  }

  async function completeDocumentUpload({documentId,versionId,actorSubject,sha256Hex,scanStatus,detectedContentType,completedAt}={}) {
    if (!/^[0-9a-f]{64}$/.test(sha256Hex || "") || !["clean","rejected","not_scanned"].includes(scanStatus) ||
        !["application/pdf","image/jpeg","image/png","image/webp"].includes(detectedContentType)) {
      throw new Error("DOCUMENT_SCAN_EVIDENCE_INVALID");
    }
    return withTransaction(async client => {
      const current=await client.query(
        `select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id,v.upload_status,v.scan_status
         from documents d join document_versions v on v.document_id=d.document_id
         where d.document_id=$1 and v.document_version_id=$2 for update of d,v`,
        [documentId,versionId]
      );
      if(!current.rowCount)return {notFound:true};
      const uploadDocument=current.rows[0];
      if(uploadDocument.lead_id){
        const consentRows=await client.query(
          "select purpose from consent_records where lead_id=$1 and status='active' and ((purpose='client_processing' and company_id is null) or (purpose='company_transfer' and company_id=$2 and verification_method='email_otp')) for share",
          [uploadDocument.lead_id,uploadDocument.company_id]
        );
        const purposes=new Set(consentRows.rows.map(row=>row.purpose));
        if(!purposes.has("client_processing") ||
           (uploadDocument.category!=="partner_source_material" && !purposes.has("company_transfer")))
          return {consentRevoked:true};
      }
      if(["quarantined","available"].includes(current.rows[0].upload_status))
        return {completed:true,alreadyCompleted:true,scanStatus:current.rows[0].scan_status};
      if(current.rows[0].upload_status!=="pending_upload")return {conflict:true};
      const updated=await client.query(
        `update document_versions
         set sha256_hex=$3,upload_status='quarantined',scan_status=$4,
             review_status=case when $4 in ('clean','not_scanned') then 'approved' else 'pending_review' end,
             reviewed_by=case when $4 in ('clean','not_scanned') then 'system:auto_upload' else null end,
             reviewed_at=case when $4 in ('clean','not_scanned') then $5 else null end,uploaded_at=$5,
             scan_completed_at=case when $4 in ('clean','rejected') then $5 else null end
         where document_version_id=$2 and document_id=$1 and upload_status='pending_upload'
         returning document_version_id`,
        [documentId,versionId,sha256Hex,scanStatus,completedAt]
      );
      if(!updated.rowCount)return {conflict:true};
      const details=JSON.stringify({scanStatus,detectedContentType,sha256Hex});
      const completionActions=scanStatus==="not_scanned"
        ? ["upload.completed","scan.skipped"]
        : ["upload.completed","scan.completed"];
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,$2,$3,$6,$4::jsonb,$5),
               ($1,$2,$3,$7,$4::jsonb,$5)`,
        [documentId,versionId,actorSubject,details,completedAt,completionActions[0],completionActions[1]]
      );
      if(scanStatus==="rejected") {
        await client.query(
          `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
           values($1,$2,$3,'document.auto_rejected',$4::jsonb,$5)`,
          [documentId,versionId,actorSubject,details,completedAt]
        );
      }
      return {completed:true,scanStatus};
    });
  }


  async function listExpiredDocumentUploadIntents({limit=100,graceMinutes=15}={}) {
    const safeLimit=Math.min(Math.max(Number.parseInt(limit,10)||100,1),500);
    const safeGrace=Math.min(Math.max(Number.parseInt(graceMinutes,10)||15,1),1440);
    const result=await pool.query(
      `select d.document_id,v.document_version_id,v.storage_key,v.upload_expires_at
       from documents d join document_versions v on v.document_id=d.document_id
       where v.upload_status='pending_upload' and v.upload_expires_at is not null
         and v.upload_expires_at <= now() - ($2::int * interval '1 minute')
       order by v.upload_expires_at asc
       limit $1`,
      [safeLimit,safeGrace]
    );
    return result.rows.map(row=>({
      documentId:row.document_id,versionId:row.document_version_id,
      objectKey:row.storage_key,uploadExpiresAt:row.upload_expires_at
    }));
  }

  async function getExpiredDocumentUploadCleanupIntent({documentId,versionId,graceMinutes=15}={}) {
    const safeGrace=Math.min(Math.max(Number.parseInt(graceMinutes,10)||15,1),1440);
    const result=await pool.query(
      `select v.storage_key,v.upload_expires_at
       from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$1 and v.document_version_id=$2
         and v.upload_status='pending_upload' and v.upload_expires_at is not null
         and v.upload_expires_at <= now() - ($3::int * interval '1 minute')
       limit 1`,
      [documentId,versionId,safeGrace]
    );
    const row=result.rows[0];
    return row?{documentId,versionId,objectKey:row.storage_key,uploadExpiresAt:row.upload_expires_at}:null;
  }

  async function markDocumentUploadExpired({documentId,versionId,graceMinutes=15,actorSubject="system:document-upload-cleanup",expiredAt=new Date().toISOString()}={}) {
    const safeGrace=Math.min(Math.max(Number.parseInt(graceMinutes,10)||15,1),1440);
    return withTransaction(async client=>{
      const current=await client.query(
        `select v.upload_status,v.upload_expires_at,
                (v.upload_expires_at <= now() - ($3::int * interval '1 minute')) as grace_elapsed
         from documents d join document_versions v on v.document_id=d.document_id
         where d.document_id=$1 and v.document_version_id=$2
         for update of d,v`,
        [documentId,versionId,safeGrace]
      );
      if(!current.rowCount)return {notFound:true};
      const row=current.rows[0];
      if(row.upload_status!=="pending_upload"||!row.upload_expires_at||row.grace_elapsed!==true)
        return {notExpired:true};
      const updated=await client.query(
        `update document_versions set upload_status='failed'
         where document_id=$1 and document_version_id=$2 and upload_status='pending_upload'
         returning document_version_id`,
        [documentId,versionId]
      );
      if(!updated.rowCount)return {notExpired:true};
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,$2,$3,'upload.failed',$4::jsonb,$5)`,
        [documentId,versionId,actorSubject,JSON.stringify({reason:"signed_upload_expired",uploadExpiresAt:row.upload_expires_at}),expiredAt]
      );
      return {expired:true};
    });
  }

  async function listPendingPublishedQuarantineCleanup({limit=100}={}) {
    const safeLimit=Math.min(Math.max(Number.parseInt(limit,10)||100,1),500);
    const result=await pool.query(
      `select d.document_id,v.document_version_id,v.storage_key
       from documents d join document_versions v on v.document_id=d.document_id
       where v.upload_status='available' and v.quarantine_deleted_at is null
       order by v.uploaded_at asc limit $1`,[safeLimit]
    );
    return result.rows.map(row=>({documentId:row.document_id,versionId:row.document_version_id,objectKey:row.storage_key}));
  }

  async function getPendingPublishedQuarantineCleanup({documentId,versionId}={}) {
    const result=await pool.query(
      `select v.storage_key from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$1 and v.document_version_id=$2
         and v.upload_status='available' and v.quarantine_deleted_at is null limit 1`,
      [documentId,versionId]
    );
    const row=result.rows[0];
    return row?{documentId,versionId,objectKey:row.storage_key}:null;
  }

  async function markDocumentQuarantineCleanupComplete({documentId,versionId,actorSubject='system:document-upload-cleanup',cleanedAt=clock()}={}) {
    if(typeof actorSubject!=='string'||!actorSubject.trim()||actorSubject.length>200) throw new Error('DOCUMENT_CLEANUP_ACTOR_INVALID');
    return withTransaction(async client=>{
      const updated=await client.query(
        `update document_versions v set quarantine_deleted_at=$3
         from documents d where d.document_id=$1 and v.document_id=d.document_id
           and v.document_version_id=$2 and v.upload_status='available' and v.quarantine_deleted_at is null
         returning v.document_version_id`,[documentId,versionId,cleanedAt]
      );
      if(!updated.rowCount) {
        const current=await client.query(`select v.quarantine_deleted_at,v.upload_status from documents d join document_versions v on v.document_id=d.document_id where d.document_id=$1 and v.document_version_id=$2`,[documentId,versionId]);
        if(current.rows[0]?.upload_status==='available'&&current.rows[0]?.quarantine_deleted_at) return {cleaned:true,alreadyCleaned:true};
        return {cleaned:false};
      }
      await client.query(`insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at) values($1,$2,$3,'document.quarantine_cleaned',$4::jsonb,$5)`,
        [documentId,versionId,actorSubject,JSON.stringify({quarantineDeleted:true}),cleanedAt]);
      return {cleaned:true,alreadyCleaned:false};
    });
  }

  async function enqueueOrphanedPublishedObject({documentId,versionId,objectKey,actorSubject,createdAt=clock()}={}) {
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    if(!uuid.test(String(documentId||""))||!uuid.test(String(versionId||""))||
       objectKey!==`documents/${documentId}/${versionId}`||
       typeof actorSubject!=="string"||!actorSubject.trim()||actorSubject.length>200)
      throw new Error("DOCUMENT_ORPHAN_CLEANUP_INPUT_INVALID");
    const inserted=await pool.query(
      `insert into document_storage_cleanup_queue(object_key,document_id,document_version_id,reason,created_by,created_at)
       select $1,d.document_id,v.document_version_id,'publication_denied_after_copy',$4,$5
       from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$2 and v.document_version_id=$3
         and not (v.upload_status='available' and v.published_storage_key=$1)
       on conflict(object_key) do nothing returning object_key`,
      [objectKey,documentId,versionId,actorSubject,createdAt]
    );
    if(inserted.rowCount===1) return {queued:true,alreadyQueued:false};
    const existing=await pool.query(
      "select status from document_storage_cleanup_queue where object_key=$1",[objectKey]);
    if(existing.rows[0]?.status==="pending") return {queued:true,alreadyQueued:true};
    if(existing.rows[0]?.status==="deleted") return {queued:false,alreadyCleaned:true};
    return {queued:false,notEligible:true};
  }

  async function listPendingOrphanedPublishedObjects({limit=100}={}) {
    const safeLimit=Math.min(Math.max(Number.parseInt(limit,10)||100,1),500);
    const result=await pool.query(
      `select q.object_key,q.document_id,q.document_version_id
       from document_storage_cleanup_queue q
       join document_versions v on v.document_id=q.document_id and v.document_version_id=q.document_version_id
       where q.status='pending'
         and not (v.upload_status='available' and v.published_storage_key=q.object_key)
       order by q.created_at asc limit $1`,[safeLimit]
    );
    return result.rows.map(row=>({objectKey:row.object_key,documentId:row.document_id,versionId:row.document_version_id}));
  }

  async function getPendingOrphanedPublishedObject({documentId,versionId,objectKey}={}) {
    const result=await pool.query(
      `select q.object_key,q.document_id,q.document_version_id
       from document_storage_cleanup_queue q
       join document_versions v on v.document_id=q.document_id and v.document_version_id=q.document_version_id
       where q.document_id=$1 and q.document_version_id=$2 and q.object_key=$3 and q.status='pending'
         and not (v.upload_status='available' and v.published_storage_key=q.object_key)
       limit 1`,[documentId,versionId,objectKey]
    );
    const row=result.rows[0];
    return row?{objectKey:row.object_key,documentId:row.document_id,versionId:row.document_version_id}:null;
  }

  async function recordOrphanedPublishedObjectCleanupFailure({objectKey,errorCode,attemptedAt=clock()}={}) {
    const safeCode=/^[A-Z0-9_]{1,80}$/.test(String(errorCode||""))?errorCode:"DOCUMENT_CLEANUP_FAILED";
    const result=await pool.query(
      `update document_storage_cleanup_queue
       set attempts=attempts+1,last_error_code=$2,updated_at=$3
       where object_key=$1 and status='pending' returning object_key`,
      [objectKey,safeCode,attemptedAt]
    );
    return {recorded:result.rowCount===1};
  }

  async function markOrphanedPublishedObjectCleaned({objectKey,actorSubject,cleanedAt=clock()}={}) {
    if(typeof actorSubject!=="string"||!actorSubject.trim()||actorSubject.length>200)
      throw new Error("DOCUMENT_CLEANUP_ACTOR_INVALID");
    return withTransaction(async client=>{
      const result=await client.query(
        `update document_storage_cleanup_queue
         set status='deleted',deleted_by=$2,deleted_at=$3,updated_at=$3
         where object_key=$1 and status='pending'
         returning document_id,document_version_id`,
        [objectKey,actorSubject,cleanedAt]
      );
      if(!result.rowCount) {
        const existing=await client.query(
          "select status from document_storage_cleanup_queue where object_key=$1",[objectKey]);
        return {cleaned:existing.rows[0]?.status==="deleted",alreadyCleaned:existing.rows[0]?.status==="deleted"};
      }
      return {cleaned:true,alreadyCleaned:false};
    });
  }

  async function withDocumentPublicationLock({documentId,versionId}={}, operation) {
    if(typeof documentId!=="string"||!documentId||typeof versionId!=="string"||!versionId||typeof operation!=="function")
      throw new Error("DOCUMENT_PUBLICATION_LOCK_INPUT_INVALID");
    const client=await pool.connect();
    const lockKey=`obektika:document-publication:${documentId}:${versionId}`;
    let locked=false;
    try {
      const acquired=await client.query(
        "select pg_try_advisory_lock(hashtextextended($1, 0)) as locked",[lockKey]
      );
      if(acquired.rows?.[0]?.locked!==true) return {locked:false};
      locked=true;
      return {locked:true,result:await operation()};
    } finally {
      if(locked) {
        try {
          const released=await client.query("select pg_advisory_unlock(hashtextextended($1, 0)) as unlocked",[lockKey]);
          if(released.rows?.[0]?.unlocked!==true) throw new Error("DOCUMENT_PUBLICATION_LOCK_RELEASE_FAILED");
          client.release();
        } catch(error) {
          // Destroy a connection whose session lock could not be released;
          // returning it to the pool could strand the lock for another request.
          client.release(error);
          throw error;
        }
      } else client.release();
    }
  }

  async function getDocumentPublicationIntent({documentId,versionId}={}) {
    const result=await pool.query(
      `select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id,v.storage_key,v.published_storage_key,
              v.byte_size,v.sha256_hex,v.upload_status,v.scan_status,v.review_status
       from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$1 and v.document_version_id=$2 and d.deleted_at is null
         and (d.lead_id is null or (
           exists(select 1 from consent_records cp where cp.lead_id=d.lead_id and cp.purpose='client_processing' and cp.status='active')
           and (d.category='partner_source_material' or exists(select 1 from consent_records ct where ct.lead_id=d.lead_id
             and ct.purpose='company_transfer' and ct.company_id=d.company_id and ct.status='active' and ct.verification_method='email_otp'))
         ))
       limit 1`,
      [documentId,versionId]
    );
    const row=result.rows[0];
    if(!row)return {notFound:true};
    if(row.upload_status==="available" && row.published_storage_key) return {
      available:true,sourceObjectKey:row.storage_key,destinationObjectKey:row.published_storage_key,
      contentLength:Number(row.byte_size),sha256Hex:row.sha256_hex,scanStatus:row.scan_status,uploadStatus:row.upload_status
    };
    if(row.upload_status!=="quarantined" || !["clean","not_scanned"].includes(row.scan_status) || row.review_status!=="approved")
      return {notPublishable:true,uploadStatus:row.upload_status,scanStatus:row.scan_status,reviewStatus:row.review_status};
    return {
      sourceObjectKey:row.storage_key,destinationObjectKey:`documents/${documentId}/${versionId}`,
      contentLength:Number(row.byte_size),sha256Hex:row.sha256_hex,scanStatus:row.scan_status,uploadStatus:row.upload_status
    };
  }

  async function markDocumentVersionAvailable({documentId,versionId,publishedStorageKey,actorSubject,publishedAt}={}) {
    const expectedKey=`documents/${documentId}/${versionId}`;
    if(publishedStorageKey!==expectedKey || typeof actorSubject!=="string" || !actorSubject.trim())
      throw new Error("DOCUMENT_PUBLICATION_INPUT_INVALID");
    return withTransaction(async client=>{
      const current=await client.query(
        `select d.lead_id,d.company_id,d.category,v.upload_status,v.scan_status,v.review_status,v.reviewed_by,v.published_storage_key
         from documents d join document_versions v on v.document_id=d.document_id
         where d.document_id=$1 and v.document_version_id=$2 and d.deleted_at is null
         for update of d,v`,
        [documentId,versionId]
      );
      if(!current.rowCount)return {notFound:true};
      const row=current.rows[0];
      if(row.lead_id){
        const consentRows=await client.query(
          "select purpose from consent_records where lead_id=$1 and status='active' and ((purpose='client_processing' and company_id is null) or (purpose='company_transfer' and company_id=$2 and verification_method='email_otp')) for share",
          [row.lead_id,row.company_id]
        );
        const purposes=new Set(consentRows.rows.map(item=>item.purpose));
        if(!purposes.has("client_processing") ||
           (row.category!=="partner_source_material" && !purposes.has("company_transfer")))
          return {consentRevoked:true};
      }
      if(row.upload_status==="available" && row.published_storage_key===publishedStorageKey)
        return {published:true,alreadyPublished:true,publishedAt};
      if(row.upload_status!=="quarantined" || !["clean","not_scanned"].includes(row.scan_status) || row.review_status!=="approved")
        return {notPublishable:true};
      const updated=await client.query(
        `update document_versions set upload_status='available',published_storage_key=$3
         where document_id=$1 and document_version_id=$2 and upload_status='quarantined'
           and scan_status in ('clean','not_scanned') and review_status='approved'
         returning document_version_id`,
        [documentId,versionId,publishedStorageKey]
      );
      if(!updated.rowCount)return {conflict:true};
      const publicationDetails=JSON.stringify({uploadStatus:"available"});
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,$2,$3,'document.published',$4::jsonb,$5)`,
        [documentId,versionId,actorSubject,publicationDetails,publishedAt]
      );
      if(row.scan_status==="not_scanned" && row.reviewed_by==="system:auto_upload") {
        await client.query(
          `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
           values($1,$2,$3,'document.auto_released',$4::jsonb,$5)`,
          [documentId,versionId,actorSubject,JSON.stringify({reason:"scanner_unavailable",releaseMode:"automatic"}),publishedAt]
        );
      }
      return {published:true,alreadyPublished:false,publishedAt};
    });
  }

  async function reviewDocumentVersion({documentId,versionId,decision,note="",actorSubject,reviewedAt}={}) {
    if (!["approved","rejected"].includes(decision) || typeof actorSubject !== "string" || !actorSubject.trim())
      throw new Error("DOCUMENT_REVIEW_INPUT_INVALID");
    const noteText=typeof note === "string" ? note.trim() : "";
    if (noteText.length < 3 || noteText.length > 2000)
      throw new Error("DOCUMENT_REVIEW_NOTE_REQUIRED");
    const noteCipher=security.encrypt(noteText);
    return withTransaction(async client => {
      const current=await client.query(
        `select d.document_id,d.lead_id,v.document_version_id,v.upload_status,v.scan_status,v.review_status
         from documents d join document_versions v on v.document_id=d.document_id
         where d.document_id=$1 and v.document_version_id=$2 and d.deleted_at is null
         for update of d,v`,
        [documentId,versionId]
      );
      if(!current.rowCount)return {notFound:true};
      const row=current.rows[0];
      if(row.upload_status!=="quarantined" || !["clean","not_scanned"].includes(row.scan_status))
        return {notReviewable:true,uploadStatus:row.upload_status,scanStatus:row.scan_status};
      if(row.review_status!=="pending_review")return {conflict:true,reviewStatus:row.review_status};
      const updated=await client.query(
        `update document_versions
         set review_status=$3,reviewed_by=$4,reviewed_at=$5,review_note_cipher=$6
         where document_id=$1 and document_version_id=$2 and review_status='pending_review'
         returning review_status`,
        [documentId,versionId,decision,actorSubject,reviewedAt,noteCipher]
      );
      if(!updated.rowCount)return {conflict:true};
      const action=decision==="approved"?"review.approved":"review.rejected";
      const details=JSON.stringify({decision,hasNote:Boolean(noteText)});
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,$2,$3,$4,$5::jsonb,$6)`,
        [documentId,versionId,actorSubject,action,details,reviewedAt]
      );
      return {reviewed:true,decision,reviewedAt};
    });
  }

  // Metadata-only document registry reads. Private storage keys, hashes and review notes
  // are intentionally excluded from every DTO returned to browser clients.
  const documentSelect = `
    select d.document_id,d.lead_id,d.partner_id,d.company_id,d.category,d.audience,d.title,d.created_by,d.created_at,
      v.document_version_id,v.version_number,v.original_filename,v.detected_mime_type,v.byte_size,
      v.upload_status,v.scan_status,v.review_status,v.uploaded_at,v.scan_completed_at,v.reviewed_at,v.reviewed_by,
      d.access_blocked_at,v.created_at as version_created_at
    from documents d
    left join lateral (
      select document_version_id,version_number,original_filename,detected_mime_type,byte_size,
        upload_status,scan_status,review_status,uploaded_at,scan_completed_at,reviewed_at,reviewed_by,created_at
      from document_versions where document_id=d.document_id
      order by version_number desc limit 1
    ) v on true`;
  const documentDto = row => ({
    documentId:row.document_id,leadId:row.lead_id,partnerId:row.partner_id,companyId:row.company_id,
    category:row.category,audience:row.audience,accessBlockedAt:iso(row.access_blocked_at),
    title:row.title,createdBy:row.created_by,createdAt:iso(row.created_at),
    currentVersion:row.document_version_id ? {
      versionId:row.document_version_id,versionNumber:row.version_number,filename:row.original_filename,
      mimeType:row.detected_mime_type,byteSize:Number(row.byte_size),uploadStatus:row.upload_status,
      scanStatus:row.scan_status,reviewStatus:row.review_status,
      releaseMode:row.reviewed_by === "system:auto_upload" ? "automatic" : "manual",
      uploadedAt:iso(row.uploaded_at),scanCompletedAt:iso(row.scan_completed_at),reviewedAt:iso(row.reviewed_at),
      createdAt:iso(row.version_created_at)
    } : null
  });
  async function listPartnerDocuments(partnerId,{limit=25,offset=0}={}) {
    const [rows,count]=await Promise.all([
      pool.query(`${documentSelect}
        where d.partner_id=$1 and d.lead_id is not null and d.deleted_at is null
          and d.audience in ('partner_and_admin','assigned_parties_and_admin')
          and exists(select 1 from leads l where l.lead_id=d.lead_id and l.partner_id=$1
            and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active'))
        order by d.created_at desc,d.document_id desc limit $2 offset $3`,[partnerId,limit,offset]),
      pool.query(`select count(*)::int total from documents d
        where d.partner_id=$1 and d.lead_id is not null and d.deleted_at is null
          and d.audience in ('partner_and_admin','assigned_parties_and_admin')
          and exists(select 1 from leads l where l.lead_id=d.lead_id and l.partner_id=$1
            and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active'))`,[partnerId])
    ]);
    return {items:rows.rows.map(documentDto),total:count.rows[0].total};
  }
  async function listCompanyDocuments(companyId,{includeLeadDocuments=true,limit=25,offset=0}={}) {
    const leadClause=includeLeadDocuments
      ? `and (d.lead_id is null or exists(select 1 from leads l where l.lead_id=d.lead_id and l.company_id=$1
          and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
          and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
            and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')))`
      : "and d.lead_id is null";
    const platformContractClause=includeLeadDocuments
      ? "or (d.category='platform_company_contract' and d.audience='company_and_admin')"
      : "";
    const [rows,count]=await Promise.all([
      pool.query(`${documentSelect}
        where d.company_id=$1 and d.deleted_at is null
          and (
            (d.category in ('company_registration','representative_authority') and d.audience='company_and_admin')
            ${platformContractClause}
            or (d.category not in ('company_registration','representative_authority','platform_company_contract')
              and d.audience in ('company_and_admin','assigned_parties_and_admin'))
          )
          ${leadClause}
        order by d.created_at desc,d.document_id desc limit $2 offset $3`,[companyId,limit,offset]),
      pool.query(`select count(*)::int total from documents d
        where d.company_id=$1 and d.deleted_at is null
          and (
            (d.category in ('company_registration','representative_authority') and d.audience='company_and_admin')
            ${platformContractClause}
            or (d.category not in ('company_registration','representative_authority','platform_company_contract')
              and d.audience in ('company_and_admin','assigned_parties_and_admin'))
          )
          ${leadClause}`,[companyId])
    ]);
    return {items:rows.rows.map(documentDto),total:count.rows[0].total};
  }
  const adminDocumentDto = row => ({
    ...documentDto(row),partnerId:row.partner_id,companyId:row.company_id
  });
  async function listAdminDocuments({reviewStatus=null,limit=25,offset=0}={}) {
    const statusClause=reviewStatus ? "and coalesce(v.review_status,'pending_review')=$1" : "";
    const args=reviewStatus ? [reviewStatus,limit,offset] : [limit,offset];
    const lim=reviewStatus ? "$2" : "$1", off=reviewStatus ? "$3" : "$2";
    const [rows,count]=await Promise.all([
      pool.query(`${documentSelect}
        where d.deleted_at is null ${statusClause}
        order by d.created_at desc,d.document_id desc limit ${lim} offset ${off}`,args),
      pool.query(`select count(*)::int total from documents d
        left join lateral (select review_status from document_versions where document_id=d.document_id
          order by version_number desc limit 1) v on true
        where d.deleted_at is null ${statusClause}`,reviewStatus?[reviewStatus]:[])
    ]);
    return {items:rows.rows.map(adminDocumentDto),total:count.rows[0].total};
  }

  async function getDocumentDownloadIntent({documentId,versionId,actorRole,partnerId,companyId}={}) {
    if(!["admin","partner","company"].includes(actorRole))return {notFound:true};
    const result=await pool.query(
      `select d.document_id,d.lead_id,d.partner_id,d.company_id,d.category,d.audience,d.title,d.deleted_at,
              v.document_version_id,v.original_filename,v.detected_mime_type,v.byte_size,
              v.upload_status,v.scan_status,v.review_status,v.published_storage_key,d.access_blocked_at
       from documents d join document_versions v on v.document_id=d.document_id
       where d.document_id=$1 and v.document_version_id=$2 and d.deleted_at is null
         and ($3='admin' or d.access_blocked_at is null)
         and (
           $3='admin'
           or ($3='partner' and d.partner_id=$4 and d.lead_id is not null
             and d.audience in ('partner_and_admin','assigned_parties_and_admin')
             and exists(select 1 from leads l where l.lead_id=d.lead_id and l.partner_id=$4
               and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')))
           or ($3='company' and d.company_id=$5 and exists(
             select 1 from companies c where c.company_id=$5 and c.status='active' and (
               (d.category in ('company_registration','representative_authority')
                 and d.lead_id is null and d.audience='company_and_admin')
               or (c.representative_verification_status='verified' and (
                 (d.category='platform_company_contract' and d.lead_id is null and d.audience='company_and_admin')
                 or (d.lead_id is not null and d.audience in ('company_and_admin','assigned_parties_and_admin')
                   and exists(select 1 from leads l where l.lead_id=d.lead_id and l.company_id=$5
                     and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
                     and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
                       and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp'))))
               ))
             )
           ))
         )
       limit 1`,
      [documentId,versionId,actorRole,partnerId||null,companyId||null]
    );
    const row=result.rows[0];
    if(!row)return {notFound:true};
    const document={
      documentId:row.document_id,leadId:row.lead_id,partnerId:row.partner_id,companyId:row.company_id,
      category:row.category,audience:row.audience,title:row.title,deletedAt:row.deleted_at,
      accessBlockedAt:row.access_blocked_at,
      currentVersion:{versionId:row.document_version_id,filename:row.original_filename,
        mimeType:row.detected_mime_type,byteSize:Number(row.byte_size),uploadStatus:row.upload_status,
        scanStatus:row.scan_status,reviewStatus:row.review_status}
    };
    if(row.upload_status!=="available"||!["clean","not_scanned"].includes(row.scan_status)||row.review_status!=="approved"||
       typeof row.published_storage_key!=="string"||!row.published_storage_key)
      return {notAvailable:true,document};
    return {document,objectKey:row.published_storage_key,contentType:row.detected_mime_type,
      filename:row.original_filename};
  }

  async function setDocumentAccessBlocked({documentId,blocked,actorSubject,note="",changedAt}={}) {
    if(typeof blocked!=="boolean"||typeof actorSubject!=="string"||!actorSubject.trim())
      throw new Error("DOCUMENT_ACCESS_BLOCK_INPUT_INVALID");
    const noteText=typeof note==="string"?note.trim().slice(0,2000):"";
    const noteCipher=noteText?security.encrypt(noteText):null;
    return withTransaction(async client=>{
      const current=await client.query(
        `select access_blocked_at from documents where document_id=$1 and deleted_at is null for update`,
        [documentId]
      );
      if(!current.rowCount)return {notFound:true};
      const wasBlocked=current.rows[0].access_blocked_at!=null;
      if(wasBlocked===blocked)return {changed:false,blocked};
      const updated=await client.query(
        `update documents set access_blocked_at=$2,access_blocked_by=$3,access_block_note_cipher=$4
         where document_id=$1 and deleted_at is null returning document_id`,
        [documentId,blocked?changedAt:null,blocked?actorSubject:null,blocked?noteCipher:null]
      );
      if(!updated.rowCount)return {notFound:true};
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,null,$2,$3,$4::jsonb,$5)`,
        [documentId,actorSubject,blocked?"document.access_blocked":"document.access_unblocked",
          JSON.stringify({hasNote:Boolean(noteText)}),changedAt]
      );
      return {changed:true,blocked,changedAt};
    });
  }

  async function recordDocumentAccessGrant({documentId,versionId,actorSubject,actorRole,partnerId,companyId,grantedAt}={}) {
    if(!["admin","partner","company"].includes(actorRole)||typeof actorSubject!=="string"||!actorSubject.trim())
      throw new Error("DOCUMENT_ACCESS_INPUT_INVALID");
    return withTransaction(async client=>{
      const current=await client.query(
        `select d.document_id,d.lead_id,v.document_version_id,v.upload_status,v.scan_status,v.review_status
         from documents d join document_versions v on v.document_id=d.document_id
         where d.document_id=$1 and v.document_version_id=$2 and d.deleted_at is null
           and ($3='admin' or d.access_blocked_at is null) and v.upload_status='available' and v.scan_status in ('clean','not_scanned') and v.review_status='approved'
           and (
             $3='admin'
             or ($3='partner' and d.partner_id=$4 and d.lead_id is not null
               and d.audience in ('partner_and_admin','assigned_parties_and_admin')
               and exists(select 1 from leads l where l.lead_id=d.lead_id and l.partner_id=$4
                 and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')))
             or ($3='company' and d.company_id=$5 and exists(
               select 1 from companies c where c.company_id=$5 and c.status='active' and (
                 (d.category in ('company_registration','representative_authority')
                   and d.lead_id is null and d.audience='company_and_admin')
                 or (c.representative_verification_status='verified' and (
                   (d.category='platform_company_contract' and d.lead_id is null and d.audience='company_and_admin')
                   or (d.lead_id is not null and d.audience in ('company_and_admin','assigned_parties_and_admin')
                     and exists(select 1 from leads l where l.lead_id=d.lead_id and l.company_id=$5
                       and exists(select 1 from consent_records cp where cp.lead_id=l.lead_id and cp.purpose='client_processing' and cp.status='active')
                       and exists(select 1 from consent_records ct where ct.lead_id=l.lead_id and ct.purpose='company_transfer'
                         and ct.company_id=l.company_id and ct.status='active' and ct.verification_method='email_otp')))
                 ))
               )
             ))
           )
         for update of d,v`,
        [documentId,versionId,actorRole,partnerId||null,companyId||null]
      );
      if(!current.rowCount)return {notFound:true};
      if(current.rows[0].lead_id && actorRole!=="admin"){
        const consentSql = actorRole==="partner"
          ? "select purpose from consent_records where lead_id=$1 and purpose='client_processing' and status='active' for share"
          : "select purpose from consent_records where lead_id=$1 and status='active' and ((purpose='client_processing' and company_id is null) or (purpose='company_transfer' and company_id=$2 and verification_method='email_otp')) for share";
        const consentParams = actorRole==="partner" ? [current.rows[0].lead_id] : [current.rows[0].lead_id,companyId];
        const lockedConsents=await client.query(consentSql,consentParams);
        const purposes=new Set(lockedConsents.rows.map(row=>row.purpose));
        if(!purposes.has("client_processing") || (actorRole==="company" && !purposes.has("company_transfer")))
          return {notFound:true};
      }
      await client.query(
        `insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
         values($1,$2,$3,'access.granted',$4::jsonb,$5)`,
        [documentId,versionId,actorSubject,JSON.stringify({role:actorRole}),grantedAt]
      );
      return {granted:true};
    });
  }

  async function createNotification(record) {
    const result = await pool.query(
      `insert into user_notifications
       (recipient_user_id,recipient_role,event_type,title,body,entity_type,entity_id,action_path,dedupe_key,created_at)
       values ($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10)
       on conflict (dedupe_key) do nothing returning notification_id`,
      [record.recipientUserId,record.recipientRole,record.eventType,record.title,record.body,
       record.entityType,record.entityId || null,record.actionPath,record.dedupeKey || null,record.createdAt || clock()]
    );
    return result.rows[0]?.notification_id || null;
  }

  async function listNotifications(userId, {limit=25,offset=0}={}) {
    const [items,count] = await Promise.all([
      pool.query(`select notification_id,event_type,title,body,entity_type,entity_id,action_path,created_at,read_at
        from user_notifications where recipient_user_id=$1
          and event_type not in ('commission.partner_first_payable','commission.partner_second_payable')
        order by created_at desc,notification_id desc limit $2 offset $3`,[userId,limit,offset]),
      pool.query(`select count(*)::int total,count(*) filter(where read_at is null)::int unread
        from user_notifications where recipient_user_id=$1
          and event_type not in ('commission.partner_first_payable','commission.partner_second_payable')`,[userId])
    ]);
    return {items:items.rows.map(row=>({notificationId:row.notification_id,eventType:row.event_type,title:row.title,
      body:row.body,entityType:row.entity_type,entityId:row.entity_id,actionPath:row.action_path,
      createdAt:iso(row.created_at),readAt:iso(row.read_at)})),
      total:count.rows[0].total,unreadCount:count.rows[0].unread};
  }

  async function markNotificationRead(userId, notificationId, readAt=clock()) {
    const result=await pool.query(`update user_notifications set read_at=coalesce(read_at,$3)
      where recipient_user_id=$1 and notification_id=$2 returning notification_id,read_at`,[userId,notificationId,readAt]);
    return result.rowCount ? {notificationId:result.rows[0].notification_id,readAt:iso(result.rows[0].read_at)} : null;
  }

  async function markAllNotificationsRead(userId, readAt=clock()) {
    const result=await pool.query(`update user_notifications set read_at=$2
      where recipient_user_id=$1 and read_at is null returning notification_id`,[userId,readAt]);
    return {updated:result.rowCount};
  }

  async function deleteAllNotifications(userId) {
    const result=await pool.query(`delete from user_notifications where recipient_user_id=$1`,[userId]);
    return {deleted:Number(result.rowCount||0)};
  }

  return { createConsentOtpChallenge, invalidateConsentOtpChallenge, createConsentRequest, getConsentRequest, getConsentTransferOtpTarget, confirmConsentRequest, getConsentByRevocationToken, listLeadConsents, revokeConsent, enqueueOrphanedPublishedObject, listPendingOrphanedPublishedObjects, getPendingOrphanedPublishedObject, recordOrphanedPublishedObjectCleanupFailure, markOrphanedPublishedObjectCleaned, listPendingPublishedQuarantineCleanup, getPendingPublishedQuarantineCleanup, markDocumentQuarantineCleanupComplete, listExpiredDocumentUploadIntents, getExpiredDocumentUploadCleanupIntent, markDocumentUploadExpired, getAccountByEmailHash, setPendingAccountEmail, createAuthEmailToken, markAuthEmailOutboxSent, markAuthEmailOutboxFailed, consumeAuthEmailToken, createDocumentUploadIntent, getDocumentUploadIntent, completeDocumentUpload, withDocumentPublicationLock, getDocumentPublicationIntent, markDocumentVersionAvailable, reviewDocumentVersion, getDocumentDownloadIntent, setDocumentAccessBlocked, recordDocumentAccessGrant, listPartnerDocuments, listCompanyDocuments, listAdminDocuments, createNotification, listNotifications, markNotificationRead, markAllNotificationsRead, deleteAllNotifications, reconcilePartnerCommissionNotifications, recordCommissionMilestones, ready, healthCheck, bootstrapAdmin, createCompany, listCompanies, setCompanyStatus, setPartnerStatus, updateCompanyProfile, updateCompanyPrivacyPolicyUrl, updateCompanyRepresentativeVerification, getCompanyProfile, saveLeadContractClearance, assignLeadToCompany, listCompanyLeads, listCompanyDealReports, listCompanyLeadEvents, updateCompanyLead, insertCompanyDealReport, reviewCompanyDealReport, registerVerifiedPayment, listAdminVerifiedPayments, listAdminCompanyDealReports, saveCommissionTerms, recordCompanyCommissionReceipt, recordPartnerCommissionDistribution, listAdminCommissionSettlements, recordCommissionPayment, listAdminCommission, getPartnerCommission, getPartnerApplicationConsentTemplate, insertApplication, insertLead, getPartnerProfile, listPartnerLeads, listPartnerLeadEvents, getPartnerOverview, listAdminLeads, listAdminLeadEvents, listAdminPartners, listAdminPartnerLeads, getAdminOverview, reviewLead, listApplications, reviewApplication, activateInvitation, reissueInvitation };
}