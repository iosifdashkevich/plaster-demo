import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createHandler as createHandlerImplementation, currentDateInTimeZone } from "./handler.js";

const createHandler = (options = {}) => createHandlerImplementation({ personalDataIntakeEnabled: true, ...options });

const origin = "https://iosifdashkevich.github.io";
const testSecurity = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
const event = (method, path, body = {}, headers = {}) => ({
  httpMethod: method, path, headers: { origin, ...headers }, body: JSON.stringify(body)
});

test("no-backdating date uses the platform business timezone and supports regional overrides", () => {
  assert.equal(currentDateInTimeZone(new Date("2026-12-08T20:30:00.000Z")), "2026-12-08");
  assert.equal(currentDateInTimeZone(new Date("2026-12-08T21:00:00.000Z")), "2026-12-09");
  assert.equal(currentDateInTimeZone(new Date("2026-12-08T15:30:00.000Z"), "Asia/Vladivostok"), "2026-12-09");
});

test("health reports unconfigured until persistence is connected", async () => {
  const res = await createHandler()({ httpMethod: "GET", path: "/health", headers: { origin } });
  assert.equal(res.statusCode, 503);
  const payload = JSON.parse(res.body);
  assert.equal(payload.status, "not_ready");
  assert.deepEqual(payload.capabilities, {
    documentStorage: false,
    malwareScanning: false,
    documentUploads: false,
    documentAutomaticRelease: false
  });
});

test("health reports private uploads independently from optional antivirus scanning", async () => {
  const repository = { ready: true, healthCheck: async () => true, insertApplication: async () => ({}), insertLead: async () => ({}) };
  const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
  const cases = [
    { storage: true, scanner: false, expected: { documentStorage: true, malwareScanning: false, documentUploads: true, documentAutomaticRelease: true } },
    { storage: false, scanner: true, expected: { documentStorage: false, malwareScanning: true, documentUploads: false, documentAutomaticRelease: false } },
    { storage: true, scanner: true, expected: { documentStorage: true, malwareScanning: true, documentUploads: true, documentAutomaticRelease: true } }
  ];
  for (const item of cases) {
    const handler = createHandler({
      repository, security,
      storage: { enabled: item.storage },
      scanner: { enabled: item.scanner }
    });
    const result = await handler({ httpMethod: "GET", path: "/health", headers: { origin } });
    assert.equal(result.statusCode, 200);
    assert.deepEqual(JSON.parse(result.body).capabilities, item.expected);
  }
});

test("rejects foreign browser origins", async () => {
  const res = await createHandler({ repository: { ready: true } })({
    httpMethod: "POST", path: "/partner-applications", headers: { origin: "https://evil.example" }, body: "{}"
  });
  assert.equal(res.statusCode, 403);
});

test("does not accept real data while storage is disconnected", async () => {
  const res = await createHandler({personalDataIntakeEnabled:true})({
    ...event("POST", "/partner-applications", { name: "Test", contact: "+79991234567", email: "partner@example.com", city: "Moscow", role: "agent", consent: true, consentVersion: "partner-application-consent-v2" })
  });
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).error, "SERVICE_NOT_CONFIGURED");
});

test("partner applications fail closed when no active electronic consent template exists", async () => {
  let inserted = false;
  const repository = { ready: true, insertApplication: async value => { inserted = true; return value; }, insertLead: async value => value };
  const security = { encrypt: value => "enc:" + value, contactHash: value => "hmac:" + value, hashOpaque: value => "token-hash:" + value };
  const res = await createHandler({ repository, security, personalDataIntakeEnabled:true })(
    event("POST", "/partner-applications", {
      name: "Test User", contact: "+79991234567", email: "partner@example.com", city: "Moscow", role: "agent",
      consent: true, consentVersion: "partner-application-consent-v2"
    })
  );
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).error, "PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED");
  assert.equal(inserted, false);
});
test("partner application consent is separately accepted by the server and bound to a single application",async()=>{
 const template={version:"partner-application-draft-2026-12-12",templateSha256:"a".repeat(64),
  textTemplate:"Согласие {{SUBJECT_NAME}} · {{SUBJECT_EMAIL}} · обработка OBEKTIKA."};
 let saved;
 const hash=value=>crypto.createHash("sha256").update(String(value)).digest("hex");
 const security={encrypt:value=>"enc:"+value,contactHash:value=>hash("contact:"+String(value).trim().toLowerCase()),hashOpaque:hash};
 const repository={ready:true,getPartnerApplicationConsentTemplate:async()=>template,
  insertApplication:async value=>(saved=value,{applicationId:"application-1"})};
 const handler=createHandler({repository,security,personalDataIntakeEnabled:true});
 const preview=await handler(event("POST","/partner-application-consent/preview",{}));
 assert.equal(preview.statusCode,200);
 assert.equal(JSON.parse(preview.body).version,template.version);
 const accepted=await handler(event("POST","/partner-application-consent/accept",{
  name:"Test User",email:"partner@example.com",version:template.version,templateSha256:template.templateSha256,confirmed:true
 }));
 assert.equal(accepted.statusCode,200);
 const receipt=JSON.parse(accepted.body);
 assert.ok(receipt.receiptToken);
 assert.ok(receipt.grantedAt);
 const receiptPayload=JSON.parse(Buffer.from(receipt.receiptToken.split(".")[0],"base64url").toString("utf8"));
 assert.equal(receiptPayload.nameHash,hash("obektika-partner-applicant-name:v1:Test User"),"applicant names must use a dedicated keyed-hash domain, not the phone/email normalizer");
 const encoded=receipt.receiptToken.split(".")[0];
 const expiredPayload=JSON.parse(Buffer.from(encoded,"base64url").toString("utf8"));
 expiredPayload.issuedAt-=31*60*1000;
 const expiredEncoded=Buffer.from(JSON.stringify(expiredPayload),"utf8").toString("base64url");
 const expiredReceipt=expiredEncoded+"."+hash("obektika-partner-application-consent:v1:"+expiredEncoded);
 const expired=await handler(event("POST","/partner-applications",{
  name:"Test User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",consentReceipt:expiredReceipt
 }));
 assert.equal(expired.statusCode,409);
 assert.equal(JSON.parse(expired.body).error,"PARTNER_APPLICATION_CONSENT_RECEIPT_INVALID_OR_EXPIRED");
 const forged=await handler(event("POST","/partner-applications",{
  name:"Test User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",consent:true
 }));
 assert.equal(forged.statusCode,409);
 assert.equal(JSON.parse(forged.body).error,"PARTNER_APPLICATION_CONSENT_RECEIPT_INVALID_OR_EXPIRED");
 const res=await handler(event("POST","/partner-applications",{
  name:"Test User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",
  consentReceipt:receipt.receiptToken
 }));
 assert.equal(res.statusCode,201);
 assert.equal(saved.consentCaptureMethod,"server_signed_receipt");
 assert.equal(saved.consentVersion,template.version);
 assert.ok(saved.consentTextSnapshot.includes("Test User"));
 assert.ok(saved.consentTextSnapshot.includes("partner@example.com"));
 assert.equal(saved.consentAt,receipt.grantedAt);
 assert.equal(saved.consentTextSha256,hash(saved.consentTextSnapshot));
 assert.equal(saved.consentTextSnapshotCipher,"enc:"+saved.consentTextSnapshot);
 assert.match(saved.consentReceiptNonce,/^[0-9a-f]{64}$/);
});

test("partner consent receipt issuance is blocked before reading personal data when intake is disabled",async()=>{
 let templateReads=0;
 const repository={ready:true,getPartnerApplicationConsentTemplate:async()=>{
  templateReads++;
  return {version:"partner-v1",templateSha256:"a".repeat(64),textTemplate:"{{SUBJECT_NAME}} {{SUBJECT_EMAIL}}"};
 }};
 const handler=createHandler({
  repository,
  security:{encrypt:x=>x,contactHash:()=> "b".repeat(64),hashOpaque:x=>x},
  personalDataIntakeEnabled:false
 });
 const res=await handler(event("POST","/partner-application-consent/accept",{
  name:"Test User",email:"partner@example.com",version:"partner-v1",
  templateSha256:"a".repeat(64),confirmed:true
 }));
 assert.equal(res.statusCode,503);
 assert.equal(JSON.parse(res.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 assert.equal(templateReads,0,"disabled intake must reject before loading or issuing a receipt");
});

test("partner application remains blocked by the global personal data intake flag",async()=>{
 let inserted=false;
 const repository={ready:true,
  getPartnerApplicationConsentTemplate:async()=>({version:"partner-v1",templateSha256:"a".repeat(64),textTemplate:"{{SUBJECT_NAME}} {{SUBJECT_EMAIL}}"}),
  insertApplication:async()=>{inserted=true;return {applicationId:"unexpected"}}
 };
 const handler=createHandler({repository,security:{encrypt:x=>x,contactHash:()=> "b".repeat(64),hashOpaque:x=>x},personalDataIntakeEnabled:false});
 const res=await handler(event("POST","/partner-applications",{
  name:"Test User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",
  consent:true,consentVersion:"partner-v1",consentTemplateSha256:"a".repeat(64)
 }));
 assert.equal(res.statusCode,503);
 assert.equal(JSON.parse(res.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 assert.equal(inserted,false);
});

test("partner application requires a valid phone as a contact field", async () => {
  let inserted = false;
  const repository = { ready: true, insertApplication: async value => { inserted = true; return value; }, insertLead: async value => value };
  const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
  for (const contact of ["", "not-a-phone"]) {
    const res = await createHandler({ repository, security })(
      event("POST", "/partner-applications", {
        name: "Test User", contact, email: "partner@example.com", city: "Moscow", role: "agent",
        consent: true, consentVersion: "partner-application-consent-v2"
      })
    );
    assert.equal(res.statusCode, 400);
  }
  assert.equal(inserted, false);
});

test("partner application rejects malformed email before persistence", async () => {
  let inserted = false;
  const repository = { ready: true, insertApplication: async value => { inserted = true; return value; }, insertLead: async value => value };
  const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
  const res = await createHandler({ repository, security })(
    event("POST", "/partner-applications", { name: "Test User", contact: "+79991234567", email: "not-an-email", city: "Moscow", role: "agent", consent: true, consentVersion: "partner-application-consent-v2" })
  );
  assert.equal(res.statusCode, 400);
  assert.equal(inserted, false);
});

test("partner application receipt is bound to the exact applicant identity and cannot be forged",async()=>{
 const template={version:"partner-application-draft-2026-12-12",templateSha256:"a".repeat(64),
  textTemplate:"Согласие {{SUBJECT_NAME}} · {{SUBJECT_EMAIL}}."};
 const hash=value=>crypto.createHash("sha256").update(String(value)).digest("hex");
 const security={encrypt:value=>"enc:"+value,contactHash:value=>hash("contact:"+String(value).trim().toLowerCase()),hashOpaque:hash};
 let inserted=false;
 const repository={ready:true,getPartnerApplicationConsentTemplate:async()=>template,
  insertApplication:async()=>{inserted=true;return {applicationId:"application-1"}}};
 const handler=createHandler({repository,security,personalDataIntakeEnabled:true});
 const accepted=await handler(event("POST","/partner-application-consent/accept",{
  name:"Test User",email:"partner@example.com",version:template.version,templateSha256:template.templateSha256,confirmed:true
 }));
 const receipt=JSON.parse(accepted.body).receiptToken;
 const changedIdentity=await handler(event("POST","/partner-applications",{
  name:"Another User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",consentReceipt:receipt
 }));
 assert.equal(changedIdentity.statusCode,409);
 assert.equal(JSON.parse(changedIdentity.body).error,"PARTNER_APPLICATION_CONSENT_RECEIPT_MISMATCH");
 const forged=await handler(event("POST","/partner-applications",{
  name:"Test User",contact:"+79991234567",email:"partner@example.com",city:"Москва",role:"designer",consentReceipt:"forged.receipt"
 }));
 assert.equal(forged.statusCode,409);
 assert.equal(JSON.parse(forged.body).error,"PARTNER_APPLICATION_CONSENT_RECEIPT_INVALID_OR_EXPIRED");
 assert.equal(inserted,false);
});

test("partner can list only own leads; client cannot override partner scope", async () => {
  let scopedPartnerId;
  let page;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    listPartnerLeads: async (partnerId, options) => {
      scopedPartnerId = partnerId; page = options;
      return { items: [{ leadId: "lead-1", partnerId: "partner-A", status: "submitted", clientName: "Private Name", clientPhone: "+79990000000", clientEmail: "private@example.com", clientNameCipher: "secret", clientPhoneCipher: "secret", clientEmailCipher: "secret", phoneHash: "private" }], total: 1 };
    }
  };
  const auth = { requirePartner: async () => ({ partnerId: "partner-A", status: "active", userId: "user-A" }) };
  const res = await createHandler({ repository, auth, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })({
    httpMethod: "GET", path: "/partner/leads", headers: { origin },
    queryStringParameters: { partnerId: "partner-B", limit: "500", offset: "-1" }
  });
  assert.equal(res.statusCode, 200);
  assert.equal(scopedPartnerId, "partner-A");
  assert.deepEqual(page, { limit: 100, offset: 0 });
  const lead = JSON.parse(res.body).leads[0];
  assert.equal(lead.leadId, "lead-1");
  assert.equal("clientNameCipher" in lead, false);
  assert.equal("clientPhoneCipher" in lead, false);
  assert.equal("phoneHash" in lead, false);
  assert.equal("clientName" in lead, false);
  assert.equal("clientPhone" in lead, false);
  assert.equal("clientEmail" in lead, false);
  assert.equal("clientEmailCipher" in lead, false);
});

test("partner commission endpoint derives tenant scope from the authenticated principal", async () => {
  let scopedPartnerId;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getPartnerCommission:async partnerId=>(scopedPartnerId=partnerId,[{leadId:"lead-own",partnerCommission:2000,paidAmount:1000,remainingAmount:1000}])};
  const auth={requirePartner:async()=>({partnerId:"partner-A",status:"active",userId:"user-A"})};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})({
    httpMethod:"GET",path:"/partner/commission",headers:{origin},
    queryStringParameters:{partnerId:"partner-B"}
  });
  assert.equal(res.statusCode,200);
  assert.equal(scopedPartnerId,"partner-A");
  assert.deepEqual(JSON.parse(res.body).commissions,[{leadId:"lead-own",partnerCommission:2000,paidAmount:1000,remainingAmount:1000}]);
});

test("partner lead list rejects inactive partner", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    listPartnerLeads: async () => { throw new Error("must not be called"); } };
  const res = await createHandler({ repository, auth: { requirePartner: async () => ({ partnerId: "partner-A", status: "suspended" }) },
    security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("GET", "/partner/leads")
  );
  assert.equal(res.statusCode, 401);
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

test("admin application list requires administrator authorization", async () => {
  let called = false;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    listApplications: async () => { called = true; return { items: [], total: 0 }; }
  };
  const res = await createHandler({ repository, auth: { requireAdmin: async () => null }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("GET", "/admin/applications")
  );
  assert.equal(res.statusCode, 401);
  assert.equal(called, false);
});

test("authorized admin can list applications with bounded pagination", async () => {
  let options;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    listApplications: async value => { options = value; return { items: [{ applicationId: "a1", name: "Partner", contact: "+79990000000", city: "Екатеринбург", role: "agent", status: "pending_review", nameCipher: "secret-cipher", contactHash: "private-hmac", internalDbKey: "must-not-leak" }], total: 1 }; }
  };
  const res = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-1", role: "admin" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })({
    httpMethod: "GET", path: "/admin/applications", headers: { origin }, queryStringParameters: { status: "pending_review", limit: "500", offset: "-4" }
  });
  assert.equal(res.statusCode, 200);
  assert.equal(options.status, "pending_review");
  assert.equal(options.limit, 100);
  assert.equal(options.offset, 0);
  const body = JSON.parse(res.body);
  assert.equal(body.total, 1);
  assert.equal(body.applications[0].name, "Partner");
  assert.equal(body.applications[0].contact, "+79990000000");
  assert.equal("nameCipher" in body.applications[0], false);
  assert.equal("contactHash" in body.applications[0], false);
  assert.equal("internalDbKey" in body.applications[0], false);
  const invalidFilter = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-1" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })({
    httpMethod: "GET", path: "/admin/applications", headers: { origin }, queryStringParameters: { status: "sql-injection-or-unknown" }
  });
  assert.equal(invalidFilter.statusCode, 400);
});

test("admin can review application only with an allowed status", async () => {
  let review;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    reviewApplication: async (id, value) => (review = { applicationId: id, previousStatus: "pending_review", ...value, status: value.status })
  };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const auth = { requireAdmin: async () => ({ userId: "admin-1", role: "admin" }) };
  const res = await createHandler({ repository, auth, security })(
    event("PATCH", "/admin/applications/123e4567-e89b-12d3-a456-426614174000", { status: "approved", note: "Reviewed" })
  );
  assert.equal(res.statusCode, 200);
  assert.equal(review.status, "approved");
  assert.equal(review.reviewerSubject, "admin-1");
  assert.deepEqual(review.allowedPreviousStatuses, ["pending_review", "needs_info"]);
  const invalid = await createHandler({ repository, auth, security })(
    event("PATCH", "/admin/applications/123e4567-e89b-12d3-a456-426614174000", { status: "paid" })
  );
  assert.equal(invalid.statusCode, 400);
  const staleReview = await createHandler({
    repository: { ready: true, insertApplication: async x => x, insertLead: async x => x,
      reviewApplication: async (id, value) => ({ applicationId: id, previousStatus: "approved", status: value.status }) },
    auth, security
  })(event("PATCH", "/admin/applications/123e4567-e89b-12d3-a456-426614174000", { status: "rejected" }));
  assert.equal(staleReview.statusCode, 409);
  assert.equal(JSON.parse(staleReview.body).error, "INVALID_APPLICATION_TRANSITION");
});

test("admin lead queue requires admin and returns only explicit safe fields", async () => {
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    listAdminLeads: async opts => ({ total: 1, items: [{ leadId: "lead-x", partnerId: "partner-x", clientName: "Client", clientPhone: "+79990000000", status: "submitted", clientPhoneCipher: "secret", phoneHash: "private", internalKey: "hidden" }] })
  };
  const denied = await createHandler({ repository, auth: { requireAdmin: async () => null }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(event("GET", "/admin/leads"));
  assert.equal(denied.statusCode, 401);
  const allowed = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-1" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })({
    httpMethod: "GET", path: "/admin/leads", headers: { origin }, queryStringParameters: { limit: "999", offset: "-1" }
  });
  assert.equal(allowed.statusCode, 200);
  const body = JSON.parse(allowed.body);
  assert.equal(body.limit, 100);
  assert.equal(body.offset, 0);
  assert.equal(body.leads[0].clientPhone, "+79990000000");
  assert.equal("clientPhoneCipher" in body.leads[0], false);
  assert.equal("phoneHash" in body.leads[0], false);
  assert.equal("internalKey" in body.leads[0], false);
});

test("admin lead search passes bounded non-sensitive query to repository", async () => {
  let received;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listAdminLeads:async options=>(received=options,{items:[],total:0})};
  const auth={requireAdmin:async()=>({userId:"admin-search"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  const result=await handler({...event("GET","/admin/leads"),queryStringParameters:{status:"in_progress",q:"Москва",limit:"40",offset:"20"}});
  assert.equal(result.statusCode,200);
  assert.deepEqual(received,{status:"in_progress",q:"Москва",limit:40,offset:20});
  const tooShort=await handler({...event("GET","/admin/leads"),queryStringParameters:{q:"a"}});
  assert.equal(tooShort.statusCode,400);
  assert.equal(JSON.parse(tooShort.body).error,"LEAD_SEARCH_TOO_SHORT");
});

test("admin review can update review statuses but cannot bypass assignment or company operations", async () => {
  let reviewArgs;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    reviewLead: async (id, args) => (reviewArgs = { leadId: id, previousStatus: "duplicate_check", status: args.status }) };
  const res = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-7" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("PATCH", "/admin/leads/123e4567-e89b-12d3-a456-426614174000", { status: "approved", previousStatus: "duplicate_check", note: "checked" })
  );
  assert.equal(res.statusCode, 200);
  assert.deepEqual(reviewArgs, { leadId: "123e4567-e89b-12d3-a456-426614174000", previousStatus: "duplicate_check", status: "approved" });
  for (const status of ["transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"]) {
    const invalid = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-7" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
      event("PATCH", "/admin/leads/123e4567-e89b-12d3-a456-426614174000", { status })
    );
    assert.equal(invalid.statusCode, 400, status);
    assert.equal(JSON.parse(invalid.body).error, "INVALID_LEAD_STATUS", status);
  }
});

test("partner activation consumes a valid invitation through repository", async () => {
  let activation;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    activateInvitation: async (hash, passwordHash, activatedAt) => (activation = { hash, passwordHash, activatedAt, invalid: false, email: "partner@example.com", contact: "+79990000000", referralCode: "PL-TEST" }) };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => "hashed:" + x };
  const token = "A".repeat(43);
  const res = await createHandler({ repository, security, emailAuth: { ready: true, sendVerification: async () => true } })(
    event("POST", "/partner-activation", { token, password: "a-very-long-password", confirmPassword: "a-very-long-password" })
  );
  assert.equal(res.statusCode, 201);
  assert.equal(activation.hash, "hashed:" + token);
  assert.equal(activation.passwordHash.startsWith("scrypt$"), true);
  assert.equal(JSON.parse(res.body).status, "activated");
  assert.equal(JSON.parse(res.body).login, "partner@example.com");
  assert.equal(JSON.parse(res.body).contactPhone, "+79990000000");
});

test("admin can reissue an invitation only through approved application repository", async () => {
  let appId;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    reissueInvitation: async (id, args) => { appId = id; assert.equal(args.reviewerSubject, "admin-1"); return { token: "A".repeat(43), expiresAt: "2026-12-11T00:00:00.000Z", contact: "partner@example.test", partnerName: "Partner" }; } };
  const res = await createHandler({ repository, auth: { requireAdmin: async () => ({ userId: "admin-1" }) }, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("POST", "/admin/applications/123e4567-e89b-12d3-a456-426614174000/invitation")
  );
  assert.equal(res.statusCode, 200);
  assert.equal(appId, "123e4567-e89b-12d3-a456-426614174000");
  assert.equal(JSON.parse(res.body).invitation.link.includes("#activate?token="), true);
  assert.equal(JSON.parse(res.body).invitation.link.startsWith("https://partner.obektika.ru/partner.html#activate?token="), true);
});

test("partner profile endpoint uses authenticated partner ID and returns referral code", async () => {
  let requested;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getPartnerProfile: async id => { requested = id; return { partnerId: id, name: "Partner Name", city: "Yekaterinburg", role: "agent", status: "active", referralCode: "PL-ABCD1234", createdAt: "2026-12-08T00:00:00Z", contactCipher: "private" }; } };
  const auth = { requirePartner: async () => ({ partnerId: "partner-own", status: "active", userId: "user-own" }) };
  const res = await createHandler({ repository, auth, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    { httpMethod: "GET", path: "/partner/profile", headers: { origin }, queryStringParameters: { partnerId: "partner-other" } }
  );
  assert.equal(res.statusCode, 200);
  assert.equal(requested, "partner-own");
  const profile = JSON.parse(res.body).profile;
  assert.equal(profile.referralCode, "PL-ABCD1234");
  assert.equal(profile.name, "Partner Name");
  assert.equal("contactCipher" in profile, false);
});

test("partner profile rejects missing or inactive partner", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getPartnerProfile: async () => { throw new Error("must not query inactive partner"); } };
  const res = await createHandler({ repository, auth: { requirePartner: async () => null },
    security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("GET", "/partner/profile")
  );
  assert.equal(res.statusCode, 401);
});

test("partner logout revokes bearer session through auth logout route", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  let receivedPath;
  const auth = { logout: async request => { receivedPath = request.path; return true; } };
  const res = await createHandler({ repository, auth, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("POST", "/auth/logout", {}, { authorization: "Bearer " + "x".repeat(40) })
  );
  assert.equal(res.statusCode, 200);
  assert.equal(receivedPath, "/auth/logout");
  assert.equal(JSON.parse(res.body).status, "logged_out");
});


test("company deal report is scoped to authenticated tenant and submitted for reconciliation", async () => {
  let captured;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    insertCompanyDealReport:async (leadId,companyId,report,meta)=>(captured={leadId,companyId,report,meta},{reportId:"report-1",reviewStatus:"pending_review"})};
  const security={encrypt:x=>"encrypted:"+x,contactHash:x=>x,hashOpaque:x=>x};
  const auth={requireRole:async()=>({companyId:"company-authenticated",userId:"company-user",status:"active"})};
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const res=await createHandler({repository,auth,security})(
    event("POST","/company/leads/"+leadId+"/report",{contractEstimateAmount:120000,note:"Основной договор подписан"})
  );
  assert.equal(res.statusCode,201);
  assert.equal(captured.companyId,"company-authenticated");
  assert.equal(captured.report.contractAmount,120000);
  assert.equal(captured.report.estimateAmount,120000);
  assert.equal(captured.report.paymentAmount,null);
  assert.equal(captured.report.paymentDate,null);
  assert.equal(captured.report.noteCipher,"encrypted:Основной договор подписан");
  assert.equal(captured.meta.actorSubject,"company-user");
  assert.equal(JSON.parse(res.body).reviewStatus,"pending_review");
});

test("company lead and report lists are tenant-scoped to the authenticated company", async () => {
  const calls=[];
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyLeads:async(companyId,query)=>(calls.push(["leads",companyId,query]),{items:[],total:0}),
    listCompanyDealReports:async(companyId,query)=>(calls.push(["reports",companyId,query]),{items:[],total:0})};
  const auth={requireRole:async()=>({companyId:"company-authenticated",userId:"company-user",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  for(const path of ["/company/leads","/company/reports"]){
    const request=event("GET",path);
    request.queryStringParameters={companyId:"company-attacker"};
    const res=await handler(request);
    assert.equal(res.statusCode,200);
  }
  assert.deepEqual(calls.map(([scope,companyId])=>[scope,companyId]),[
    ["leads","company-authenticated"],["reports","company-authenticated"]
  ]);
});

test("company lead and report lists reject unauthenticated access before repository reads", async () => {
  let reads=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyLeads:async()=>{reads++;return {items:[],total:0}},
    listCompanyDealReports:async()=>{reads++;return {items:[],total:0}}};
  const auth={requireRole:async()=>null};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  for(const path of ["/company/leads","/company/reports"]){
    const res=await handler(event("GET",path));
    assert.equal(res.statusCode,401);
    assert.equal(JSON.parse(res.body).error,"COMPANY_AUTH_REQUIRED");
  }
  assert.equal(reads,0);
});

test("company deal report rejects fractions of a kopek before repository write", async () => {
  let called=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    insertCompanyDealReport:async()=>{called=true;return {reportId:"report-valid",reviewStatus:"pending_review"}}};
  const auth={requireRole:async()=>({companyId:"company-1",userId:"user-1",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  for (const amount of [100.001, 12.345, "7.001"]) {
    const res=await createHandler({repository,auth,security})(
      event("POST","/company/leads/123e4567-e89b-12d3-a456-426614174000/report",{contractEstimateAmount:amount})
    );
    assert.equal(res.statusCode,400);
    assert.equal(JSON.parse(res.body).error,"INVALID_DEAL_REPORT");
  }
  const valid=await createHandler({repository,auth,security})(
    event("POST","/company/leads/123e4567-e89b-12d3-a456-426614174000/report",{contractEstimateAmount:12.34})
  );
  assert.equal(valid.statusCode,201);
  assert.equal(called,true);
});

test("company deal report rejects split or divergent estimate and contract values", async () => {
  let called=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    insertCompanyDealReport:async()=>{called=true;return {reportId:"report-valid",reviewStatus:"pending_review"}}};
  const auth={requireRole:async()=>({companyId:"company-1",userId:"user-1",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  for (const body of [
    {estimateAmount:100000},
    {contractAmount:100000},
    {estimateAmount:100000,contractAmount:100001},
    {contractEstimateAmount:100000,estimateAmount:100000,contractAmount:100001}
  ]) {
    const res=await handler(event("POST","/company/leads/123e4567-e89b-12d3-a456-426614174000/report",body));
    assert.equal(res.statusCode,400);
    assert.equal(JSON.parse(res.body).error,"INVALID_DEAL_REPORT");
  }
  assert.equal(called,false);
});

test("company deal report ignores customer payment fields and records only contract base", async () => {
  let captured;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    insertCompanyDealReport:async (leadId,companyId,report)=>(captured=report,{reportId:"report-1",reviewStatus:"pending_review"})};
  const auth={requireRole:async()=>({companyId:"company-1",userId:"user-1",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const res=await createHandler({repository,auth,security})(
    event("POST","/company/leads/123e4567-e89b-12d3-a456-426614174000/report",
      {contractEstimateAmount:50000,paymentAmount:5000,paymentDate:currentDateInTimeZone()})
  );
  assert.equal(res.statusCode,201);
  assert.equal(captured.contractAmount,50000);
  assert.equal(captured.estimateAmount,50000);
  assert.equal(captured.paymentAmount,null);
  assert.equal(captured.paymentDate,null);
});

test("administrator report queue requires admin and returns bounded filter", async () => {
  let query;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listAdminCompanyDealReports:async value=>(query=value,{items:[{reportId:"r1",note:"synthetic"}],total:1})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const auth={requireAdmin:async()=>({userId:"admin-1"})};
  const res=await createHandler({repository,auth,security})({
    httpMethod:"GET",path:"/admin/company-reports",headers:{origin},
    queryStringParameters:{status:"pending_review",limit:"500",offset:"-2"}
  });
  assert.equal(res.statusCode,200);
  assert.deepEqual(query,{limit:100,offset:0,reviewStatus:"pending_review"});
  assert.equal(JSON.parse(res.body).reports[0].reportId,"r1");
});

test("admin can review a company report; dispute requires a reason", async () => {
  let captured;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    reviewCompanyDealReport:async (id,input)=>(captured={id,input},{reportId:id,status:input.status,reviewedAt:input.reviewedAt})};
  const auth={requireAdmin:async()=>({userId:"admin-reviewer"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const reportId="123e4567-e89b-12d3-a456-426614174000";
  const missingReason=await createHandler({repository,auth,security})(
    event("PATCH","/admin/company-reports/"+reportId,{status:"disputed"})
  );
  assert.equal(missingReason.statusCode,400);
  assert.equal(JSON.parse(missingReason.body).error,"DISPUTE_REASON_REQUIRED");
  const res=await createHandler({repository,auth,security})(
    event("PATCH","/admin/company-reports/"+reportId,{status:"disputed",note:"Сумма не подтверждена"})
  );
  assert.equal(res.statusCode,200);
  assert.equal(captured.id,reportId);
  assert.equal(captured.input.reviewerSubject,"admin-reviewer");
  assert.equal(captured.input.status,"disputed");
});

test("legacy customer payment registration is disabled for administrators",async()=>{
 let called=false;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  registerVerifiedPayment:async()=>{called=true}};
 const security={encrypt:x=>"enc:"+x,contactHash:x=>"hash:"+x,hashOpaque:x=>x};
 let authorized=false;const auth={requireAdmin:async()=>authorized?({userId:"admin-pay"}):null};
 const handler=createHandler({repository,auth,security});
 const denied=await handler(event("POST","/admin/verified-payments",{reportId:"123e4567-e89b-12d3-a456-426614174000",amount:25,paymentDate:currentDateInTimeZone(),reference:"bank-123"}));
 assert.equal(denied.statusCode,401);
 authorized=true;
 const disabled=await handler(event("POST","/admin/verified-payments",{reportId:"123e4567-e89b-12d3-a456-426614174000",amount:25,paymentDate:currentDateInTimeZone(),reference:"bank-123"}));
 assert.equal(disabled.statusCode,410);
 assert.equal(JSON.parse(disabled.body).error,"LEGACY_CUSTOMER_PAYMENT_FLOW_DISABLED");
 assert.equal(called,false);
});

test("company cannot create customer-payment evidence uploads under the OBEKTIKA commission model", async () => {
  let storageCalls = 0, repositoryCalls = 0;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    getCompanyProfile: async () => ({ status: "active", representativeVerificationStatus: "verified" }),
    createDocumentUploadIntent: async () => { repositoryCalls += 1; return { created: true }; }
  };
  const auth = { requireRole: async () => ({ companyId: "company-1", userId: "company-user", status: "active" }) };
  const storage = { enabled: true, createQuarantineUpload: async () => { storageCalls += 1; throw new Error("must not create upload"); } };
  const handler = createHandler({ repository, auth, storage, security: testSecurity });
  const result = await handler(event("POST", "/documents/upload-intents", {
    category: "customer_payment_confirmation", leadId: "11111111-1111-4111-8111-111111111111",
    filename: "payment.pdf", contentType: "application/pdf", contentLength: 1024
  }));
  assert.equal(result.statusCode, 403);
  assert.equal(JSON.parse(result.body).error, "DOCUMENT_UPLOAD_FORBIDDEN");
  assert.equal(storageCalls, 0);
  assert.equal(repositoryCalls, 0);
});

test("company closeout requires explicit work-completion confirmation and never customer-payment confirmation", async () => {
  const calls=[];
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    updateCompanyLead:async (id,companyId,input)=>(calls.push({id,companyId,input}),{leadId:id,status:input.status})};
  const auth={requireRole:async()=>({companyId:"tenant-1",userId:"company-user",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  const id="123e4567-e89b-12d3-a456-426614174000";
  const missingReason=await handler(event("PATCH","/company/leads/"+id,{status:"closed"}));
  assert.equal(missingReason.statusCode,400);
  const contract=await handler(event("PATCH","/company/leads/"+id,{status:"contract"}));
  assert.equal(contract.statusCode,200);
  assert.equal(calls[0].companyId,"tenant-1");
  assert.equal(calls[0].input.status,"contract");
  const paidWithoutWorkConfirmation=await handler(event("PATCH","/company/leads/"+id,{status:"paid"}));
  assert.equal(paidWithoutWorkConfirmation.statusCode,400);
  const paid=await handler(event("PATCH","/company/leads/"+id,{status:"paid",workCompleted:true}));
  assert.equal(paid.statusCode,200);
  assert.equal(calls[1].input.workCompleted,true);
  assert.equal("finalPaymentReceived" in calls[1].input,false);
});


test("admin lead status history is protected and returns repository events", async () => {
  let requested;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listAdminLeadEvents:async (leadId,options)=>(requested={leadId,options},[{oldStatus:"transferred",newStatus:"in_progress",actorSubject:"company-user",note:null,createdAt:"2026-12-08T00:00:00.000Z"}])};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security})(
    event("GET","/admin/leads/"+leadId+"/events"));
  assert.equal(denied.statusCode,401);
  const allowed=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security})(
    event("GET","/admin/leads/"+leadId+"/events"));
  assert.equal(allowed.statusCode,200);
  assert.deepEqual(requested,{leadId,options:{limit:100}});
  assert.equal(JSON.parse(allowed.body).events[0].newStatus,"in_progress");
});


test("admin overview requires admin and exposes only operational aggregate metrics", async () => {
  let called=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,getAdminOverview:async()=>{called++;return {applications:{total:3,pending:1},leads:{total:7},companies:{total:2,active:1},reports:{pending:1,confirmed:2,disputed:0}}}};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security})(event("GET","/admin/overview"));
  assert.equal(denied.statusCode,401);assert.equal(called,0);
  const allowed=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security})(event("GET","/admin/overview"));
  assert.equal(allowed.statusCode,200);
  const body=JSON.parse(allowed.body);
  assert.equal(body.applications.total,3);
  assert.equal(body.companies.active,1);
  assert.equal(body.verifiedPayments,undefined,"legacy customer-payment totals must not leak into current admin overview");
  assert.equal(called,1);
});


test("partner overview requires active partner and scopes by session identity", async () => {
  let requestedPartner;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getPartnerOverview: async partnerId => { requestedPartner = partnerId; return { total: 17, statuses: { submitted: 4, approved: 3 }, awaitingReview: 4, approved: 3, inProgress: 6, paid: 2, closed: 2 }; } };
  const auth = { requirePartner: async () => ({ partnerId: "partner-session", status: "active", userId: "user-session" }) };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const response = await createHandler({ repository, auth, security })({
    httpMethod: "GET", path: "/partner/overview", headers: { origin },
    queryStringParameters: { partnerId: "attacker-controlled-partner" }
  });
  assert.equal(response.statusCode, 200);
  assert.equal(requestedPartner, "partner-session");
  assert.equal(JSON.parse(response.body).overview.total, 17);
});

test("partner overview rejects missing or inactive partner sessions", async () => {
  let called = false;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getPartnerOverview: async () => { called = true; return {}; } };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const response = await createHandler({ repository, auth: { requirePartner: async () => ({ partnerId: "partner-X", status: "suspended" }) }, security })(
    event("GET", "/partner/overview")
  );
  assert.equal(response.statusCode, 401);
  assert.equal(called, false);
});


test("commission terms use only approved estimate and commission percentages", async () => {
  let saved=0,savedTerms=null;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    saveCommissionTerms:async (id,terms)=>(saved++,savedTerms=terms,{leadId:id,...terms})};
  const auth={requireAdmin:async()=>({userId:"admin-commission-terms"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const base={estimateAmount:100000,totalPoolPercent:8,partnerPercent:2,
    companyId:"123e4567-e89b-12d3-a456-426614174001",
    customerAdvanceRequired:8000,contractSignedAt:"2000-01-01T12:00:00.000Z",
    objectAcceptedAt:"1999-01-01T12:00:00.000Z"};
  const ok=await handler(event("PUT","/admin/leads/"+leadId+"/commission",base));
  assert.equal(ok.statusCode,200);
  assert.equal(saved,1);
  assert.equal(savedTerms.estimateAmount,100000);
  assert.equal(savedTerms.totalPoolPercent,8);
  assert.equal(savedTerms.partnerPercent,2);
  assert.equal(Object.hasOwn(savedTerms,"customerAdvanceRequired"),false);
  assert.equal(Object.hasOwn(savedTerms,"contractSignedAt"),false);
  assert.equal(Object.hasOwn(savedTerms,"objectAcceptedAt"),false);
  const partnerMax=await handler(event("PUT","/admin/leads/"+leadId+"/commission",{...base,partnerPercent:3}));
  assert.equal(partnerMax.statusCode,200);
  assert.equal(saved,2);
  for(const body of [
    {...base,partnerPercent:3.01},{...base,partnerPercent:0.99},
    {...base,totalPoolPercent:4.99},{...base,totalPoolPercent:8.01},
    {...base,estimateAmount:1.155},{...base,companyId:"not-a-company"}
  ]){
    const invalid=await handler(event("PUT","/admin/leads/"+leadId+"/commission",body));
    assert.equal(invalid.statusCode,400);
  }
  assert.equal(saved,2);
});

test("legacy commission milestones are disabled",async()=>{
 let saved=0;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  recordCommissionMilestones:async()=>{saved++}};
 const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
 const leadId="123e4567-e89b-12d3-a456-426614174000",path="/admin/leads/"+leadId+"/commission-milestones";
 const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security})(event("PATCH",path,{contractSignedAt:currentDateInTimeZone()+"T12:00:00.000Z"}));
 assert.equal(denied.statusCode,401);
 const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin"})},security});
 const disabled=await handler(event("PATCH",path,{contractSignedAt:currentDateInTimeZone()+"T12:00:00.000Z"}));
 assert.equal(disabled.statusCode,410);
 assert.equal(JSON.parse(disabled.body).error,"LEGACY_COMMISSION_MILESTONES_DISABLED");
 assert.equal(saved,0);
});

test("legacy commission payout endpoint is disabled",async()=>{
 let recorded=0;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  recordCommissionPayment:async()=>{recorded++}};
 const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
 const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin"})},security});
 const disabled=await handler(event("POST","/admin/commission-payments",{
  leadId:"123e4567-e89b-12d3-a456-426614174000",paymentKind:"admin_single",
  amount:1.15,paymentDate:currentDateInTimeZone(),reference:"old-bank-transfer"
 }));
 assert.equal(disabled.statusCode,410);
 assert.equal(JSON.parse(disabled.body).error,"LEGACY_COMMISSION_PAYOUT_FLOW_DISABLED");
 assert.equal(recorded,0);
});

test("commission payout endpoint rejects non-admin callers before touching the ledger", async () => {
  let recorded=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    recordCommissionPayment:async()=>{recorded++;throw new Error("ledger must not be called");}};
  const security={encrypt:x=>"enc:"+x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth:{requireAdmin:async()=>null},security});
  const response=await handler(event("POST","/admin/commission-payments",{
    leadId:"123e4567-e89b-12d3-a456-426614174000",paymentKind:"partner_first",
    amount:100,paymentDate:currentDateInTimeZone(),reference:"bank-transfer-123"
  }));
  assert.equal(response.statusCode,401);
  assert.equal(JSON.parse(response.body).error,"ADMIN_AUTH_REQUIRED");
  assert.equal(recorded,0);
});

test("admin EGRUL lookup validates INN and requires an administrator", async () => {
  let lookups=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const lookupCompanyByInn=async inn=>(lookups++,{inn,shortName:"ООО ТЕСТ",fullName:"Полное ООО",registryStatus:"Действующее"});
  const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security,lookupCompanyByInn})({
    httpMethod:"GET",path:"/admin/company-lookup",headers:{origin},queryStringParameters:{inn:"7707083893"}
  });
  assert.equal(denied.statusCode,401);
  assert.equal(lookups,0);
  const invalid=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin"})},security,lookupCompanyByInn})({
    httpMethod:"GET",path:"/admin/company-lookup",headers:{origin},queryStringParameters:{inn:"123"}
  });
  assert.equal(invalid.statusCode,400);
  const allowed=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin"})},security,lookupCompanyByInn})({
    httpMethod:"GET",path:"/admin/company-lookup",headers:{origin},queryStringParameters:{inn:"7707083893"}
  });
  assert.equal(allowed.statusCode,200);
  assert.equal(JSON.parse(allowed.body).company.shortName,"ООО ТЕСТ");
  assert.equal(lookups,1);
});

test("company creation stores a fresh registry profile and pending representative verification", async () => {
  let created;
  const registry={inn:"7707083893",ogrn:"1027700132195",kpp:"770701001",fullName:"Полное ООО",
    shortName:"ООО ТЕСТ",legalAddress:"Москва",registryStatus:"Действующее",registrationDate:"1991-12-03",
    okved:"64.19",registrySource:"API-ФНС · данные ЕГРЮЛ",registryCheckedAt:"2026-12-08T00:00:00.000Z"};
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    createCompany:async input=>(created=input,{companyId:input.companyId})};
  const security={encrypt:x=>"encrypted:"+x,contactHash:x=>"hash:"+x,hashOpaque:x=>"opaque:"+x};
  const response=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security,
    emailAuth:{ready:true,sendVerification:async()=>true},lookupCompanyByInn:async inn=>({...registry,inn})})(
    event("POST","/admin/companies",{inn:"7707083893",email:"company@example.com",phone:"+79991234567",password:"long-company-password",
      representativeName:"Иван Иванов",representativePosition:"Директор"})
  );
  assert.equal(response.statusCode,201);
  assert.equal(created.companyProfile.inn,"7707083893");
  assert.equal(created.companyProfile.fullNameCipher,"encrypted:Полное ООО");
  assert.equal(created.companyProfile.representativeNameCipher,"encrypted:Иван Иванов");
  assert.equal(created.companyPhoneCipher,"encrypted:+79991234567");
  assert.equal(JSON.parse(response.body).representativeVerificationStatus,"pending");
});

test("company account creation requires a valid contact phone number", async () => {
  let created=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,createCompany:async()=>{created=true;return {companyId:"company-1"}}};
  const security={encrypt:x=>"encrypted:"+x,contactHash:x=>"hash:"+x,hashOpaque:x=>"opaque:"+x};
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security,emailAuth:{ready:true,sendVerification:async()=>true}});
  const missing=await handler(event("POST","/admin/companies",{name:"ООО Тест",email:"company@example.com",password:"long-company-password"}));
  assert.equal(missing.statusCode,400);
  const invalid=await handler(event("POST","/admin/companies",{name:"ООО Тест",email:"company@example.com",phone:"not-a-phone",password:"long-company-password"}));
  assert.equal(invalid.statusCode,400);
  assert.equal(created,false);
});

test("admin representative verification requires an explicit decision and audit note", async () => {
  let input;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    updateCompanyRepresentativeVerification:async value=>(input=value,{companyId:value.companyId,status:value.status})};
  const security={encrypt:x=>"encrypted:"+x,contactHash:x=>x,hashOpaque:x=>x};
  const companyId="123e4567-e89b-12d3-a456-426614174000";
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security});
  const bad=await handler(event("PATCH","/admin/companies/"+companyId+"/representative-verification",{status:"verified",note:""}));
  assert.equal(bad.statusCode,400);
  const good=await handler(event("PATCH","/admin/companies/"+companyId+"/representative-verification",{status:"verified",note:"Проверен документ директора"}));
  assert.equal(good.statusCode,200);
  assert.equal(input.actorSubject,"admin-1");
  assert.equal(input.noteCipher,"encrypted:Проверен документ директора");
});


test("admin can attach an INN registry profile to an existing company without recreating its account", async () => {
  let updated,created=false;
  const registry={inn:"7707083893",ogrn:"1027700132195",kpp:"770701001",fullName:"Полное ООО",
    shortName:"Краткое ООО",legalAddress:"Москва",registryStatus:"Действующее",registrationDate:"1991-12-03",
    okved:"64.19",registrySource:"API-ФНС · данные ЕГРЮЛ",registryCheckedAt:"2026-12-08T00:00:00.000Z"};
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    updateCompanyProfile:async input=>(updated=input,{companyId:input.companyId}),createCompany:async()=>{created=true}};
  const security={encrypt:x=>"encrypted:"+x,contactHash:x=>x,hashOpaque:x=>x};
  const companyId="123e4567-e89b-12d3-a456-426614174000";
  const response=await createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security,
    lookupCompanyByInn:async inn=>({...registry,inn})})(
    event("PATCH","/admin/companies/"+companyId+"/profile",{inn:"7707083893",representativeName:"Иван Иванов",representativePosition:"Директор"})
  );
  assert.equal(response.statusCode,200);
  assert.equal(updated.companyId,companyId);
  assert.equal(updated.companyProfile.inn,"7707083893");
  assert.equal(updated.companyProfile.legalAddressCipher,"encrypted:Москва");
  assert.equal(updated.companyProfile.representativeNameCipher,"encrypted:Иван Иванов");
  assert.equal(created,false);
});

test("notifications are scoped to authenticated user and return unread count", async () => {
  let requestedUser, requestedPage, reconciledPartner;
  const repository = { ready:true, insertApplication:async x=>x, insertLead:async x=>x,
    reconcilePartnerCommissionNotifications:async partnerId=>{reconciledPartner=partnerId;return {created:1};},
    listNotifications:async (userId,options)=>{requestedUser=userId;requestedPage=options;return {
      items:[{notificationId:"00000000-0000-4000-8000-000000000001",title:"Новая заявка",body:"Поступила новая заявка",actionPath:"/admin/leads",readAt:null}],
      total:4,unreadCount:2
    };}};
  const auth={requireRole:async (_event,roles)=>{assert.deepEqual(roles,["admin","partner","company"]);return {userId:"user-1",partnerId:"partner-1",role:"partner"};}};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})({
    ...event("GET","/notifications"),queryStringParameters:{userId:"user-2",limit:"500",offset:"999999999"}
  });
  assert.equal(res.statusCode,200);
  assert.equal(requestedUser,"user-1");
  assert.equal(reconciledPartner,"partner-1");
  assert.deepEqual(requestedPage,{limit:100,offset:1_000_000});
  assert.equal(JSON.parse(res.body).unreadCount,2);
});

test("notifications reject unauthenticated requests", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,listNotifications:async()=>{throw new Error("must not run");}};
  const res=await createHandler({repository,auth:{requireRole:async()=>null},security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(event("GET","/notifications"));
  assert.equal(res.statusCode,401);
});

test("notification deletion always uses the authenticated user scope", async () => {
  let deletedFor;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    deleteAllNotifications:async userId=>(deletedFor=userId,{deleted:4})};
  const auth={requireRole:async()=>({userId:"user-A",role:"partner"})};
  const handler=createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}});
  const deleted=await handler({...event("DELETE","/notifications"),queryStringParameters:{userId:"user-B"}});
  assert.equal(deleted.statusCode,200);
  assert.deepEqual(JSON.parse(deleted.body),{deleted:4});
  assert.equal(deletedFor,"user-A");
  const denied=await createHandler({repository,auth:{requireRole:async()=>null},security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(event("DELETE","/notifications"));
  assert.equal(denied.statusCode,401);
});

test("notification read operations always use the authenticated user scope", async () => {
  let readArgs,allArgs;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    markNotificationRead:async(...args)=>(readArgs=args,{notificationId:args[1],readAt:args[2]}),
    markAllNotificationsRead:async(...args)=>(allArgs=args,{updated:3})};
  const auth={requireRole:async()=>({userId:"user-A",role:"company"})};
  const handler=createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}});
  const read=await handler(event("PATCH","/notifications/00000000-0000-4000-8000-000000000001/read"));
  assert.equal(read.statusCode,200);
  assert.equal(readArgs[0],"user-A");
  assert.equal(readArgs[1],"00000000-0000-4000-8000-000000000001");
  const all=await handler(event("POST","/notifications/read-all"));
  assert.equal(all.statusCode,200);
  assert.equal(allArgs[0],"user-A");
});


test("company lead and report lists are scoped only to the authenticated company", async () => {
  const calls=[];
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyLeads:async(companyId,options)=>(calls.push({kind:"leads",companyId,options}),{items:[{leadId:"lead-owned"}],total:1}),
    listCompanyDealReports:async(companyId,options)=>(calls.push({kind:"reports",companyId,options}),{items:[{reportId:"report-owned"}],total:1})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const auth={requireRole:async(_event,roles)=>{assert.deepEqual(roles,["company"]);return {companyId:"company-authenticated",userId:"company-user",status:"active"};}};
  const handler=createHandler({repository,auth,security});
  const leads=await handler({...event("GET","/company/leads"),queryStringParameters:{companyId:"company-attacker",limit:"500",offset:"-4"}});
  assert.equal(leads.statusCode,200);
  assert.deepEqual(calls[0],{kind:"leads",companyId:"company-authenticated",options:{status:null,limit:100,offset:0}});
  const reports=await handler({...event("GET","/company/reports"),queryStringParameters:{companyId:"company-attacker",limit:"500",offset:"-4"}});
  assert.equal(reports.statusCode,200);
  assert.deepEqual(calls[1],{kind:"reports",companyId:"company-authenticated",options:{limit:100,offset:0}});
});

test("company lead and report lists reject inactive company sessions", async () => {
  let called=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyLeads:async()=>{called=true;return {items:[],total:0};},
    listCompanyDealReports:async()=>{called=true;return {items:[],total:0};}};
  const auth={requireRole:async()=>({companyId:"company-suspended",userId:"company-user",status:"suspended"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  for(const path of ["/company/leads","/company/reports"]){
    const res=await handler(event("GET",path));
    assert.equal(res.statusCode,401);
  }
  assert.equal(called,false);
});


test("company client-data and object operations stay blocked until representative verification", async () => {
  let repositoryCalls=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"pending"}),
    listCompanyLeads:async()=>{repositoryCalls++;return {items:[],total:0};},
    listCompanyDealReports:async()=>{repositoryCalls++;return {items:[],total:0};},
    insertCompanyDealReport:async()=>{repositoryCalls++;return {reportId:"unexpected"};},
    updateCompanyLead:async()=>{repositoryCalls++;return {leadId:"unexpected"};}};
  const auth={requireRole:async()=>({companyId:"company-pending",userId:"company-user",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const handler=createHandler({repository,auth,security});
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const requests=[
    event("GET","/company/leads"),
    event("GET","/company/reports"),
    event("POST","/company/leads/"+leadId+"/report",{note:"Попытка отправить отчёт"}),
    event("PATCH","/company/leads/"+leadId,{status:"contract"})
  ];
  for(const request of requests){
    const res=await handler(request);
    assert.equal(res.statusCode,403);
    assert.equal(JSON.parse(res.body).error,"COMPANY_REPRESENTATIVE_NOT_VERIFIED");
    assert.equal(JSON.parse(res.body).verificationStatus,"pending");
  }
  assert.equal(repositoryCalls,0,"protected company data and mutation methods must not be called");
});

test("company can read its own profile before representative verification", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async companyId=>({companyId,status:"active",representativeVerificationStatus:"pending"})};
  const auth={requireRole:async()=>({companyId:"company-pending",userId:"company-user",status:"active"})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const res=await createHandler({repository,auth,security})(event("GET","/company/profile"));
  assert.equal(res.statusCode,200);
  assert.equal(JSON.parse(res.body).profile.representativeVerificationStatus,"pending");
});


test("login blocks email accounts until their address is verified", async () => {
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  const res = await createHandler({
    repository, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x },
    auth: { login: async () => ({ verificationRequired: true }) }
  })(event("POST", "/auth/login", { email: "person@example.com", password: "CorrectPassword#2026" }));
  assert.equal(res.statusCode, 403);
  assert.equal(JSON.parse(res.body).error, "EMAIL_VERIFICATION_REQUIRED");
});

test("email verification and password recovery routes use generic public responses", async () => {
  const calls = [];
  const emailAuth = {
    ready: true,
    resendVerification: async email => { calls.push(["resend", email]); return { accepted: true }; },
    requestPasswordReset: async email => { calls.push(["forgot", email]); return { accepted: true }; },
    verifyEmail: async token => { calls.push(["verify", token]); return { verified: true }; },
    resetPassword: async (token, password, confirm) => { calls.push(["reset", token, password, confirm]); return { passwordReset: true }; }
  };
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const handler = createHandler({ repository, security, emailAuth });
  const resend = await handler(event("POST", "/auth/email/verification/resend", { email: "person@example.com" }));
  const forgot = await handler(event("POST", "/auth/password/forgot", { email: "person@example.com" }));
  const verify = await handler(event("POST", "/auth/email/verify", { token: "A".repeat(43) }));
  const reset = await handler(event("POST", "/auth/password/reset", { token: "A".repeat(43), password: "New-Secure-Password#2026", confirmPassword: "New-Secure-Password#2026" }));
  assert.equal(resend.statusCode, 202);
  assert.equal(forgot.statusCode, 202);
  assert.equal(verify.statusCode, 200);
  assert.equal(reset.statusCode, 200);
  assert.deepEqual(calls.map(call => call[0]), ["resend", "forgot", "verify", "reset"]);
});

test("authenticated account email change requires a session and reserves the address", async () => {
  const calls = [];
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const emailAuth = { ready: true, requestEmailChange: async value => { calls.push(value); return { queued: true }; } };
  const auth = { authenticate: async () => ({ userId: "partner-user", role: "partner" }) };
  const handler = createHandler({ repository, security, emailAuth, auth });
  const res = await handler(event("POST", "/auth/email/change", { email: "new@example.com" }, { authorization: "Bearer " + "A".repeat(43) }));
  assert.equal(res.statusCode, 202);
  assert.deepEqual(calls[0], { userId: "partner-user", email: "new@example.com" });
});

test("admin bootstrap rejects mismatched password confirmation before creating the administrator", async () => {
  let bootstrapCalls = 0;
  let verificationCalls = 0;
  const repository = {
    ready: true, insertApplication: async value => value, insertLead: async value => value,
    bootstrapAdmin: async () => { bootstrapCalls++; return { userId: "admin-1" }; }
  };
  const emailAuth = { ready: true, sendVerification: async () => { verificationCalls++; } };
  const handler = createHandler({
    repository, security: testSecurity, emailAuth, bootstrapSecret: "S".repeat(40)
  });
  const base = {
    email: "admin@example.com", phone: "+79991234567",
    password: "A-long-admin-password", confirmPassword: "different-password",
    bootstrapToken: "B".repeat(40)
  };
  const rejected = await handler(event("POST", "/admin/bootstrap", base));
  assert.equal(rejected.statusCode, 400);
  assert.equal(JSON.parse(rejected.body).error, "VALIDATION_FAILED");
  assert.equal(bootstrapCalls, 0);
  assert.equal(verificationCalls, 0);

  const accepted = await handler(event("POST", "/admin/bootstrap", {
    ...base, confirmPassword: base.password
  }));
  assert.equal(accepted.statusCode, 201);
  assert.equal(bootstrapCalls, 1);
  assert.equal(verificationCalls, 1);
});

test("account-creation flows fail closed when email delivery is absent or not ready", async () => {
  let bootstrapped = 0, activated = 0, companiesCreated = 0;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    bootstrapAdmin: async () => { bootstrapped++; return { userId: "admin-1" }; },
    activateInvitation: async () => { activated++; return { userId: "partner-1", email: "partner@example.com", contact: "+79990000000" }; },
    createCompany: async () => { companiesCreated++; return { companyId: "company-1", userId: "company-user" }; }
  };
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const auth = { requireAdmin: async () => ({ userId: "admin-1" }) };
  const requests = [
    ["/admin/bootstrap", { email: "admin@example.com", phone: "+79991234567", password: "A-long-admin-password", confirmPassword: "A-long-admin-password", bootstrapToken: "B".repeat(40) }],
    ["/partner-activation", { token: "A".repeat(43), password: "A-long-partner-password", confirmPassword: "A-long-partner-password" }],
    ["/admin/companies", { name: "ООО Тест", email: "company@example.com", phone: "+79991234567", password: "A-long-company-password" }]
  ];
  for (const [path, body] of requests) {
    for (const emailAuth of [null, { ready: false }]) {
      const handler = createHandler({ repository, security, auth, emailAuth, bootstrapSecret: "S".repeat(40) });
      const result = await handler(event("POST", path, body));
      assert.equal(result.statusCode, 503, path + " must fail closed without a ready email delivery service");
      assert.equal(JSON.parse(result.body).error, "EMAIL_DELIVERY_NOT_CONFIGURED");
    }
  }
  assert.equal(bootstrapped, 0);
  assert.equal(activated, 0);
  assert.equal(companiesCreated, 0);
});



test("partner timeline endpoint scopes the lead to the authenticated partner", async () => {
  let scope;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listPartnerLeadEvents:async(partnerId,leadId,options)=>(scope={partnerId,leadId,options},[{eventType:"status",newStatus:"approved"}])};
  const auth={requirePartner:async()=>({partnerId:"partner-session",status:"active",userId:"partner-user"})};
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})({...event("GET","/partner/leads/"+leadId+"/events"),queryStringParameters:{partnerId:"partner-attacker"}});
  assert.equal(res.statusCode,200);
  assert.deepEqual(scope,{partnerId:"partner-session",leadId,options:{limit:100}});
  assert.deepEqual(JSON.parse(res.body).events,[{eventType:"status",newStatus:"approved"}]);
});

test("company timeline endpoint requires verified representative and scopes by session company", async () => {
  let scope;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyLeadEvents:async(companyId,leadId,options)=>(scope={companyId,leadId,options},[])};
  const auth={requireRole:async()=>({companyId:"company-session",userId:"company-user",status:"active",role:"company"})};
  const leadId="123e4567-e89b-12d3-a456-426614174000";
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})({...event("GET","/company/leads/"+leadId+"/events"),queryStringParameters:{companyId:"company-attacker"}});
  assert.equal(res.statusCode,200);
  assert.deepEqual(scope,{companyId:"company-session",leadId,options:{limit:100}});
  const denied=await createHandler({repository:{...repository,getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"pending"})},auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("GET","/company/leads/"+leadId+"/events")
  );
  assert.equal(denied.statusCode,403);
});

test("signed contract clearance accepts historical dates but rejects future and invalid calendar dates", async () => {
  let saved = 0;
  let received = null;
  const repository = {
    ready: true,
    insertApplication: async value => value,
    insertLead: async value => value,
    saveLeadContractClearance: async (leadId, contracts) => {
      saved++;
      received = { leadId, ...contracts };
      return { leadId, contractsRecorded: true, recordedAt: contracts.recordedAt };
    }
  };
  const security = { encrypt: value => value, contactHash: value => value, hashOpaque: value => value };
  const handler = createHandler({
    repository,
    auth: { requireAdmin: async () => ({ userId: "admin-contract-date-test" }) },
    security
  });
  const leadId = "123e4567-e89b-12d3-a456-426614174000";
  const path = "/admin/leads/" + leadId + "/contracts";
  const base = {
    platformContractNumber: "OB-001",
    platformContractDate: "2025-03-14",
    partnerContractNumber: "PT-001",
    partnerContractDate: "2025-03-15"
  };

  const historical = await handler(event("PUT", path, base));
  assert.equal(historical.statusCode, 200);
  assert.equal(saved, 1);
  assert.equal(received.platformContractDate, "2025-03-14");
  assert.equal(received.partnerContractDate, "2025-03-15");

  const today = currentDateInTimeZone();
  const shift = (value, days) => {
    const date = new Date(value + "T12:00:00Z");
    date.setUTCDate(date.getUTCDate() + days);
    return date.toISOString().slice(0, 10);
  };
  const future = await handler(event("PUT", path, { ...base, platformContractDate: shift(today, 1) }));
  assert.equal(future.statusCode, 400);
  assert.equal(JSON.parse(future.body).error, "CONTRACTS_REQUIRED");
  const invalidCalendarDate = await handler(event("PUT", path, { ...base, partnerContractDate: "2025-02-30" }));
  assert.equal(invalidCalendarDate.statusCode, 400);
  assert.equal(saved, 1, "invalid dates must never reach the repository");
});


test("partner document metadata is scoped to the authenticated partner", async () => {
  let scope;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listPartnerDocuments:async(partnerId,options)=>(scope={partnerId,options},{items:[{
      documentId:"doc-1",partnerId:"partner-session",companyId:"company-1",leadId:"lead-1",
      category:"partner_source_material",audience:"partner_and_admin"
    },{
      documentId:"private-doc",partnerId:"partner-session",companyId:"company-1",leadId:"lead-1",
      category:"partner_source_material",audience:"admin_only"
    }],total:1})};
  const auth={requirePartner:async()=>({partnerId:"partner-session",status:"active"})};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    {...event("GET","/partner/documents"),queryStringParameters:{partnerId:"partner-attacker",limit:"10"}});
  assert.equal(res.statusCode,200);
  assert.deepEqual(scope,{partnerId:"partner-session",options:{limit:10,offset:0}});
  const documents=JSON.parse(res.body).documents;
  assert.equal(documents.length,1,"the API policy must filter rows not shared with the partner");
  assert.equal(documents[0].documentId,"doc-1");
  assert.equal("partnerId" in documents[0],false);
  assert.equal("companyId" in documents[0],false);
});

test("pending company representatives can list only company profile documents", async () => {
  let scope;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"pending"}),
    listCompanyDocuments:async(companyId,options)=>(scope={companyId,options},{items:[{
      documentId:"company-doc",companyId:"company-session",leadId:null,
      category:"company_registration",audience:"company_and_admin"
    },{
      documentId:"pending-deal-doc",companyId:"company-session",leadId:"lead-1",
      category:"company_estimate",audience:"assigned_parties_and_admin"
    },{
      documentId:"other-company-doc",companyId:"company-other",leadId:"lead-other",
      category:"company_estimate",audience:"assigned_parties_and_admin"
    }],total:1})};
  const auth={requireRole:async()=>({companyId:"company-session",status:"active",role:"company"})};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    {...event("GET","/company/documents"),queryStringParameters:{companyId:"company-attacker"}});
  assert.equal(res.statusCode,200);
  assert.deepEqual(scope,{companyId:"company-session",options:{includeLeadDocuments:false,limit:25,offset:0}});
  const documents=JSON.parse(res.body).documents;
  assert.equal(documents.length,1,"pending representatives must never see deal documents");
  assert.equal(documents[0].documentId,"company-doc");
  assert.equal("companyId" in documents[0],false,"tenant IDs stay internal to company responses");
});

test("verified company document listing enables only repository-scoped assigned lead documents", async () => {
  let scope;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
    listCompanyDocuments:async(companyId,options)=>(scope={companyId,options},{items:[{
      documentId:"deal-doc",companyId:"company-session",leadId:"lead-assigned",
      category:"company_estimate",audience:"assigned_parties_and_admin"
    },{
      documentId:"other-company-doc",companyId:"company-other",leadId:"lead-other",
      category:"company_estimate",audience:"assigned_parties_and_admin"
    },{
      documentId:"platform-agreement",companyId:"company-session",leadId:null,
      category:"platform_company_contract",audience:"company_and_admin"
    }],total:2})};
  const auth={requireRole:async()=>({companyId:"company-session",status:"active",role:"company"})};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(event("GET","/company/documents"));
  assert.equal(res.statusCode,200);
  assert.deepEqual(scope,{companyId:"company-session",options:{includeLeadDocuments:true,limit:25,offset:0}});
  const documents=JSON.parse(res.body).documents;
  assert.equal(documents.length,2,"verified company can see only its assigned deal and own platform agreement");
  assert.deepEqual(new Set(documents.map(item=>item.documentId)),new Set(["deal-doc","platform-agreement"]));
  assert.equal(documents.every(item=>Object.hasOwn(item,"companyId")===false),true);
});

test("document access block endpoint is admin-only and validates the requested state",async()=>{
 let saved;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  setDocumentAccessBlocked:async args=>(saved=args,{changed:true,blocked:args.blocked})};
 const url="/admin/documents/11111111-1111-4111-8111-111111111111/access";
 const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security:testSecurity})(
  event("PATCH",url,{blocked:true,note:"подозрительный файл"}));
 assert.equal(denied.statusCode,401);
 assert.equal(saved,undefined);
 const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security:testSecurity});
 const invalid=await handler(event("PATCH",url,{blocked:"yes"}));
 assert.equal(invalid.statusCode,400);
 const allowed=await handler(event("PATCH",url,{blocked:true,note:"подозрительный файл"}));
 assert.equal(allowed.statusCode,200);
 assert.equal(saved.actorSubject,"admin-1");
 assert.equal(saved.blocked,true);
 assert.equal(saved.note,"подозрительный файл");
 assert.equal(JSON.parse(allowed.body).blocked,true);
});

test("admin document queue is admin-only and validates review filters", async () => {
  let filters;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listAdminDocuments:async options=>(filters=options,{items:[],total:0})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security})(event("GET","/admin/documents"));
  assert.equal(denied.statusCode,401);
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-docs"})},security});
  const invalid=await handler({...event("GET","/admin/documents"),queryStringParameters:{reviewStatus:"available"}});
  assert.equal(invalid.statusCode,400);
  const allowed=await handler({...event("GET","/admin/documents"),queryStringParameters:{reviewStatus:"pending_review",limit:"50"}});
  assert.equal(allowed.statusCode,200);
  assert.deepEqual(filters,{reviewStatus:"pending_review",limit:50,offset:0});
});


test("document metadata reads fail closed with a migration-required response", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    listPartnerDocuments:async()=>{const error=new Error("relation documents does not exist");error.code="42P01";throw error;}};
  const auth={requirePartner:async()=>({partnerId:"partner-session",status:"active"})};
  const res=await createHandler({repository,auth,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("GET","/partner/documents"));
  assert.equal(res.statusCode,503);
  assert.equal(JSON.parse(res.body).error,"DOCUMENT_REGISTRY_MIGRATION_REQUIRED");
});

test("document upload intent fails closed when private storage is not configured", async () => {
  let created = false;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    createDocumentUploadIntent: async () => { created = true; return { created: true }; } };
  const auth = { requirePartner: async () => ({ partnerId: "partner-1", userId: "user-1", status: "active" }) };
  const res = await createHandler({ repository, auth, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
    event("POST", "/documents/upload-intents", {
      category: "partner_source_material", leadId: "11111111-1111-4111-8111-111111111111",
      filename: "scope.pdf", contentType: "application/pdf", contentLength: 1024
    })
  );
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).error, "DOCUMENT_STORAGE_NOT_CONFIGURED");
  assert.equal(created, false);
});

test("partner upload intent derives tenant identity from session and stores only a quarantine target", async () => {
  let saved, storageInput;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    createDocumentUploadIntent: async record => { saved = record; return { created: true }; } };
  const auth = { requirePartner: async () => ({ partnerId: "partner-session", userId: "user-session", status: "active" }) };
  const storage = { enabled: true, createQuarantineUpload: async input => {
    storageInput = input;
    return { objectKey: `quarantine/${input.documentId}/${input.versionId}`,
      uploadUrl: "https://private.example/upload", expiresAt: "2026-12-11T12:02:00.000Z",
      requiredHeaders: { "content-type": "application/pdf", "content-length": "1024" } };
  }};
  const res = await createHandler({ repository, auth, storage, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x }, scanner: { enabled: true, scanQuarantineObject: async () => ({ status: "clean" }) } })(
    event("POST", "/documents/upload-intents", {
      category: "partner_source_material", leadId: "11111111-1111-4111-8111-111111111111",
      partnerId: "attacker-partner", companyId: "attacker-company",
      filename: "../../customer-scope.pdf", contentType: "application/pdf", contentLength: 1024
    })
  );
  assert.equal(res.statusCode, 201);
  assert.equal(saved.partnerId, "partner-session");
  assert.equal(saved.companyId, null);
  assert.equal(saved.actorUserId, "user-session");
  assert.equal(saved.filename, "customer-scope.pdf");
  assert.equal(saved.audience, "assigned_parties_and_admin");
  assert.equal(saved.uploadExpiresAt, "2026-12-11T12:02:00.000Z");
  assert.equal(storageInput.authorized, true);
  assert.equal("storageKey" in JSON.parse(res.body), false);
  assert.match(JSON.parse(res.body).uploadUrl, /^https:\/\//);
});

test("company representative can submit own profile evidence before verification but not deal files", async () => {
  let storageCalls = 0, repositoryCalls = 0;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    getCompanyProfile: async () => ({ status: "active", representativeVerificationStatus: "pending" }),
    createDocumentUploadIntent: async () => { repositoryCalls++; return { created: true }; } };
  const auth = { requireRole: async () => ({ companyId: "company-session", userId: "company-user", status: "active" }) };
  const storage = { enabled: true, createQuarantineUpload: async input => {
    storageCalls++;
    return { objectKey: `quarantine/${input.documentId}/${input.versionId}`, uploadUrl: "https://private.example/upload",
      expiresAt: "2026-12-11T12:02:00.000Z", requiredHeaders: {} };
  }};
  const handler = createHandler({ repository, auth, storage, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x }, scanner: { enabled: true, scanQuarantineObject: async () => ({ status: "clean" }) } });
  const profile = await handler(event("POST", "/documents/upload-intents", {
    category: "company_registration", filename: "registry.pdf", contentType: "application/pdf", contentLength: 2048
  }));
  assert.equal(profile.statusCode, 201);
  const deal = await handler(event("POST", "/documents/upload-intents", {
    category: "company_estimate", leadId: "11111111-1111-4111-8111-111111111111",
    filename: "estimate.pdf", contentType: "application/pdf", contentLength: 2048
  }));
  assert.equal(deal.statusCode, 403);
  assert.equal(storageCalls, 1);
  assert.equal(repositoryCalls, 1);
});

test("company estimate and signed deal documents are shared with the assigned partner and company",async()=>{
 let saved;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
  createDocumentUploadIntent:async record=>(saved=record,{created:true})};
 const auth={requireRole:async()=>({companyId:"company-1",userId:"company-user",status:"active"})};
 const storage={enabled:true,createQuarantineUpload:async input=>({objectKey:`quarantine/${input.documentId}/${input.versionId}`,
  uploadUrl:"https://private.example/upload",expiresAt:"2026-12-11T12:02:00.000Z",requiredHeaders:{}})};
 const result=await createHandler({repository,auth,storage,security:testSecurity,scanner:{enabled:false}})(
  event("POST","/documents/upload-intents",{category:"company_estimate",leadId:"11111111-1111-4111-8111-111111111111",
   filename:"estimate.pdf",contentType:"application/pdf",contentLength:1024}));
 assert.equal(result.statusCode,201);
 assert.equal(saved.audience,"assigned_parties_and_admin");
 assert.equal(saved.companyId,"company-1");
});

test("verified company can upload its platform agreement without a lead",async()=>{
 let saved;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  getCompanyProfile:async()=>({status:"active",representativeVerificationStatus:"verified"}),
  createDocumentUploadIntent:async record=>(saved=record,{created:true})};
 const auth={requireRole:async()=>({companyId:"company-1",userId:"company-user",status:"active"})};
 const storage={enabled:true,createQuarantineUpload:async input=>({objectKey:`quarantine/${input.documentId}/${input.versionId}`,
  uploadUrl:"https://private.example/upload",expiresAt:"2026-12-11T12:02:00.000Z",requiredHeaders:{}})};
 const result=await createHandler({repository,auth,storage,security:testSecurity,scanner:{enabled:false}})(
  event("POST","/documents/upload-intents",{category:"platform_company_contract",filename:"agreement.pdf",
   contentType:"application/pdf",contentLength:1024}));
 assert.equal(result.statusCode,201);
 assert.equal(saved.category,"platform_company_contract");
 assert.equal(saved.leadId,null);
 assert.equal(saved.companyId,"company-1");
 assert.equal(saved.audience,"company_and_admin");
});

test("document upload intent validates metadata and never trusts caller tenant IDs", async () => {
  let storageCalls = 0;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    createDocumentUploadIntent: async () => ({ created: true }) };
  const auth = { requirePartner: async () => ({ partnerId: "partner-session", userId: "user-session", status: "active" }) };
  const storage = { enabled: true, createQuarantineUpload: async input => {
    storageCalls++;
    return { objectKey: `quarantine/${input.documentId}/${input.versionId}`, uploadUrl: "https://private.example/upload",
      expiresAt: "2026-12-11T12:02:00.000Z", requiredHeaders: {} };
  }};
  const handler = createHandler({ repository, auth, storage, security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x }, scanner: { enabled: true, scanQuarantineObject: async () => ({ status: "clean" }) } });
  const bad = await handler(event("POST", "/documents/upload-intents", {
    category: "partner_source_material", leadId: "11111111-1111-4111-8111-111111111111",
    filename: "file.exe", contentType: "application/x-msdownload", contentLength: 1024
  }));
  assert.equal(bad.statusCode, 400);
  const forbidden = await handler(event("POST", "/documents/upload-intents", {
    category: "customer_payment_confirmation", leadId: "11111111-1111-4111-8111-111111111111",
    filename: "payment.pdf", contentType: "application/pdf", contentLength: 1024
  }));
  assert.equal(forbidden.statusCode, 401);
  assert.equal(storageCalls, 0);
});

test("upload intent is created when private storage exists and antivirus is disabled", async () => {
  let uploadCalls = 0, insertCalls = 0;
  const repository = { ready: true, insertApplication: async x => x, insertLead: async x => x,
    createDocumentUploadIntent: async () => { insertCalls++; return { created: true }; } };
  const auth = { requirePartner: async () => ({ partnerId: "partner-1", userId: "user-1", status: "active" }) };
  const storage = { enabled: true, createQuarantineUpload: async input => {
    uploadCalls++;
    return {objectKey:`quarantine/${input.documentId}/${input.versionId}`,uploadUrl:"https://private.example/upload",
      expiresAt:"2026-12-11T12:02:00.000Z",requiredHeaders:{"content-type":"application/pdf","if-none-match":"*"}};
  }};
  const security = { encrypt: x => x, contactHash: x => x, hashOpaque: x => x };
  const res = await createHandler({ repository, auth, storage, security, scanner:{enabled:false} })(
    event("POST", "/documents/upload-intents", {
      category: "partner_source_material", leadId: "11111111-1111-4111-8111-111111111111",
      filename: "scope.pdf", contentType: "application/pdf", contentLength: 1024
    })
  );
  assert.equal(res.statusCode, 201);
  assert.equal(uploadCalls, 1);
  assert.equal(insertCalls, 1);
  assert.equal(JSON.parse(res.body).uploadStatus,"pending_upload");
});

test("upload completion inspects private object and scans bytes before finalizing", async () => {
  let inspected, scanned, finalized;
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    withDocumentPublicationLock: async (_, operation) => ({locked:true,result:await operation()}),
    getDocumentUploadIntent: async args => {
      assert.deepEqual(args,{documentId:"11111111-1111-4111-8111-111111111111",
        versionId:"22222222-2222-4222-8222-222222222222",actorRole:"partner",tenantId:"partner-1",userId:"user-1"});
      return {documentId:args.documentId,versionId:args.versionId,objectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
        contentType:"application/pdf",contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"};
    },
    completeDocumentUpload: async record => { finalized=record; return {completed:true,scanStatus:record.scanStatus}; },
    getDocumentPublicationIntent:async()=>({sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"clean"}),
    markDocumentVersionAvailable:async()=>({published:true})
  };
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async args=>{
    inspected=args;return {contentLength:1024,contentType:"application/pdf"};
  },promoteQuarantinedObject:async()=>({sourceRetained:true}),deleteObject:async()=>({deleted:true})};
  const scanner={enabled:true,scanQuarantineObject:async args=>{
    scanned=args;return {status:"clean",sha256Hex:"a".repeat(64),detectedContentType:"application/pdf"};
  }};
  const res=await createHandler({repository,auth,storage,scanner,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
  );
  assert.equal(res.statusCode,200);
  assert.equal(JSON.parse(res.body).uploadStatus,"available");
  assert.equal(JSON.parse(res.body).releaseMode,"automatic");
  assert.equal(JSON.parse(res.body).scanStatus,"clean");
  assert.equal(JSON.parse(res.body).cleanupPending,true);
  assert.equal(inspected.expectedContentLength,1024);
  assert.equal(scanned.expectedContentType,"application/pdf");
  assert.equal(finalized.sha256Hex,"a".repeat(64));
  assert.equal(finalized.scanStatus,"clean");
});

test("document upload intent remains available without antivirus when private storage is configured", async () => {
  let saved=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    createDocumentUploadIntent:async()=>{saved=true;return {created:true};}};
  const auth={requirePartner:async()=>({partnerId:"partner-session",userId:"user-session",status:"active"})};
  const storage={enabled:true,createQuarantineUpload:async input=>({
    objectKey:`quarantine/${input.documentId}/${input.versionId}`,uploadUrl:"https://private.example/upload",
    expiresAt:"2026-12-11T12:02:00.000Z",requiredHeaders:{"content-type":"application/pdf","if-none-match":"*"}
  })};
  const result=await createHandler({repository,auth,storage,scanner:{enabled:false},
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/upload-intents",{category:"partner_source_material",
      leadId:"11111111-1111-4111-8111-111111111111",filename:"scope.pdf",
      contentType:"application/pdf",contentLength:1024}));
  assert.equal(result.statusCode,201);
  assert.equal(saved,true);
  assert.equal(JSON.parse(result.body).uploadStatus,"pending_upload");
});

test("document upload without antivirus is automatically released to private authorized storage", async () => {
  let finalized,hashCalls=0,scanCalls=0,publicationCalls=0,promotionCalls=0,marked;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()}),
    getDocumentUploadIntent:async args=>({documentId:args.documentId,versionId:args.versionId,
      objectKey:`quarantine/${args.documentId}/${args.versionId}`,contentType:"application/pdf",
      contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"}),
    completeDocumentUpload:async record=>{finalized=record;return {completed:true,scanStatus:record.scanStatus};},
    getDocumentPublicationIntent:async()=>{publicationCalls++;return {
      sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"not_scanned",reviewStatus:"approved"
    };},
    markDocumentVersionAvailable:async record=>{marked=record;return {published:true};}};
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:1024,contentType:"application/pdf"}),
    hashQuarantineObject:async args=>{hashCalls++;assert.equal(args.authorized,true);return {
      sha256Hex:"a".repeat(64),contentLength:1024,contentType:"application/pdf"};},
    promoteQuarantinedObject:async args=>{promotionCalls++;assert.equal(args.scanStatus,"not_scanned");
      assert.equal(args.reviewStatus,"approved");return {sourceRetained:true};}};
  const scanner={enabled:false,scanQuarantineObject:async()=>{scanCalls++;throw new Error("must not scan");}};
  const result=await createHandler({repository,auth,storage,scanner,
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload"));
  assert.equal(result.statusCode,200);
  assert.equal(hashCalls,1);
  assert.equal(scanCalls,0);
  assert.equal(publicationCalls,1);
  assert.equal(promotionCalls,1);
  assert.equal(finalized.scanStatus,"not_scanned");
  assert.equal(finalized.sha256Hex,"a".repeat(64));
  assert.ok(finalized.completedAt);
  assert.equal(marked.actorSubject,"system:auto_upload");
  assert.deepEqual(JSON.parse(result.body),{
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222",
    uploadStatus:"available",scanStatus:"not_scanned",
    reviewStatus:"approved",releaseMode:"automatic",cleanupPending:true
  });
});

test("scanner outage falls back to integrity-only automatic private release", async () => {
  let finalized=false,promoted=false;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()}),
    getDocumentUploadIntent:async args=>({documentId:args.documentId,versionId:args.versionId,
      objectKey:`quarantine/${args.documentId}/${args.versionId}`,contentType:"application/pdf",
      contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"}),
    completeDocumentUpload:async record=>{finalized=record.scanStatus==="not_scanned";return {completed:true,scanStatus:record.scanStatus};},
    getDocumentPublicationIntent:async()=>({sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"not_scanned",reviewStatus:"approved"}),
    markDocumentVersionAvailable:async()=>({published:true})};
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:1024,contentType:"application/pdf"}),
    hashQuarantineObject:async()=>({sha256Hex:"a".repeat(64),contentLength:1024,contentType:"application/pdf"}),
    promoteQuarantinedObject:async()=>{promoted=true;return {sourceRetained:true};}};
  const scanner={enabled:true,scanQuarantineObject:async()=>{throw new Error("scanner daemon unavailable");}};
  const result=await createHandler({repository,auth,storage,scanner,
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload"));
  assert.equal(result.statusCode,200);
  assert.equal(finalized,true);
  assert.equal(promoted,true);
  assert.equal(JSON.parse(result.body).scanStatus,"not_scanned");
  assert.equal(JSON.parse(result.body).releaseMode,"automatic");
});

test("invalid scanner evidence blocks finalization instead of being treated as an outage", async () => {
  for (const scanner of [
    { enabled: true, scanQuarantineObject: async () => ({ status: "clean", sha256Hex: "invalid", detectedContentType: "application/pdf" }) },
    { enabled: true, scanQuarantineObject: async () => ({ status: "clean", sha256Hex: "a".repeat(64), detectedContentType: "image/png" }) }
  ]) {
    let finalized = false;
    const repository = {
      ready: true, insertApplication: async x => x, insertLead: async x => x,
      withDocumentPublicationLock: async (_, operation) => ({locked:true,result:await operation()}),
    getDocumentUploadIntent: async args => ({
        documentId: args.documentId, versionId: args.versionId,
        objectKey: "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
        contentType: "application/pdf", contentLength: 1024, uploadStatus: "pending_upload", leadId: "lead-1"
      }),
      completeDocumentUpload: async () => { finalized = true; return { completed: true }; }
    };
    const auth = { requirePartner: async () => ({ partnerId: "partner-1", userId: "user-1", status: "active" }) };
    const storage = { enabled: true, inspectQuarantineObject: async () => ({ contentLength: 1024, contentType: "application/pdf" }) };
    const result = await createHandler({ repository, auth, storage, scanner,
      security: { encrypt: x => x, contactHash: x => x, hashOpaque: x => x } })(
      event("POST", "/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
    );
    assert.equal(result.statusCode, 503);
    assert.equal(finalized, false);
  }
});

test("infected document is quarantined as rejected and never marked clean", async () => {
  let finalized;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_, operation) => ({locked:true,result:await operation()}),
    getDocumentUploadIntent:async args=>({documentId:args.documentId,versionId:args.versionId,
      objectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentType:"application/pdf",contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"}),
    completeDocumentUpload:async record=>{finalized=record;return {completed:true,scanStatus:record.scanStatus};}};
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:1024})};
  const scanner={enabled:true,scanQuarantineObject:async()=>({status:"infected",sha256Hex:"b".repeat(64),detectedContentType:"application/pdf"})};
  const res=await createHandler({repository,auth,storage,scanner,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
  );
  assert.equal(res.statusCode,422);
  assert.equal(finalized.scanStatus,"rejected");
  assert.equal(JSON.parse(res.body).error,"DOCUMENT_UPLOAD_REJECTED");
});

test("scanner status error falls back to integrity-only automatic private release", async () => {
  let finalized=false,promoted=false,hashCalls=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()}),
    getDocumentUploadIntent:async args=>({documentId:args.documentId,versionId:args.versionId,
      objectKey:`quarantine/${args.documentId}/${args.versionId}`,contentType:"application/pdf",
      contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"}),
    completeDocumentUpload:async record=>{finalized=record.scanStatus==="not_scanned";return {completed:true,scanStatus:record.scanStatus};},
    getDocumentPublicationIntent:async()=>({sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"not_scanned",reviewStatus:"approved"}),
    markDocumentVersionAvailable:async()=>({published:true})};
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:1024,contentType:"application/pdf"}),
    hashQuarantineObject:async()=>{hashCalls++;return {sha256Hex:"a".repeat(64),contentLength:1024,contentType:"application/pdf"};},
    promoteQuarantinedObject:async()=>{promoted=true;return {sourceRetained:true};}};
  const scanner={enabled:true,scanQuarantineObject:async()=>({status:"error",sha256Hex:"c".repeat(64)})};
  const result=await createHandler({repository,auth,storage,scanner,
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload"));
  assert.equal(result.statusCode,200);
  assert.equal(finalized,true);
  assert.equal(hashCalls,1);
  assert.equal(promoted,true);
  assert.equal(JSON.parse(result.body).scanStatus,"not_scanned");
  assert.equal(JSON.parse(result.body).releaseMode,"automatic");
});

test("upload completion does not expose whether another tenant owns the document", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_, operation) => ({locked:true,result:await operation()}),
    getDocumentUploadIntent:async()=>null,completeDocumentUpload:async()=>({completed:true})};
  const auth={requirePartner:async()=>({partnerId:"partner-other",userId:"user-other",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>{throw new Error("must not be called");}};
  const scanner={enabled:true,scanQuarantineObject:async()=>{throw new Error("must not be called");}};
  const res=await createHandler({repository,auth,storage,scanner,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
  );
  assert.equal(res.statusCode,404);
  assert.equal(JSON.parse(res.body).error,"DOCUMENT_UPLOAD_NOT_FOUND");
});

test("upload completion refuses an object with a different size before scanning", async () => {
  let scanCalls=0, finalizeCalls=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_, operation) => ({locked:true,result:await operation()}),
    getDocumentUploadIntent:async args=>({documentId:args.documentId,versionId:args.versionId,
      objectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentType:"application/pdf",contentLength:1024,uploadStatus:"pending_upload",leadId:"lead-1"}),
    completeDocumentUpload:async()=>{finalizeCalls++;return {completed:true};}};
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:2048})};
  const scanner={enabled:true,scanQuarantineObject:async()=>{scanCalls++;return {status:"clean",sha256Hex:"d".repeat(64),detectedContentType:"application/pdf"};}};
  const res=await createHandler({repository,auth,storage,scanner,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
  );
  assert.equal(res.statusCode,409);
  assert.equal(scanCalls,0);
  assert.equal(finalizeCalls,0);
});

test("admin document version review is admin-only and records an exact version decision", async () => {
  let reviewed;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    reviewDocumentVersion:async args=>(reviewed=args,{reviewed:true,decision:args.decision,reviewedAt:args.reviewedAt})};
  const security={encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x};
  const url="/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/review";
  const denied=await createHandler({repository,auth:{requireAdmin:async()=>null},security})(
    event("POST",url,{decision:"approved"}));
  assert.equal(denied.statusCode,401);
  assert.equal(reviewed,undefined);
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},security});
  const result=await handler(event("POST",url,{decision:"approved",note:"Сверены реквизиты"}));
  assert.equal(result.statusCode,200);
  assert.equal(reviewed.documentId,"11111111-1111-4111-8111-111111111111");
  assert.equal(reviewed.versionId,"22222222-2222-4222-8222-222222222222");
  assert.equal(reviewed.actorSubject,"admin-1");
  assert.equal(reviewed.note,"Сверены реквизиты");
  assert.equal(JSON.parse(result.body).reviewStatus,"approved");
});

test("admin document review rejects invalid decisions and oversized notes before repository access", async () => {
  let calls=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    reviewDocumentVersion:async()=>{calls++;return {reviewed:true,decision:"approved",reviewedAt:"now"};}};
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}});
  const url="/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/review";
  const invalid=await handler(event("POST",url,{decision:"available"}));
  assert.equal(invalid.statusCode,400);
  const missingNote=await handler(event("POST",url,{decision:"rejected"}));
  assert.equal(missingNote.statusCode,400);
  const shortNote=await handler(event("POST",url,{decision:"rejected",note:"ok"}));
  assert.equal(shortNote.statusCode,400);
  const oversized=await handler(event("POST",url,{decision:"rejected",note:"x".repeat(2001)}));
  assert.equal(oversized.statusCode,400);
  assert.equal(calls,0);
});

test("admin document review cannot override a version that has not passed scanning", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    reviewDocumentVersion:async()=>({notReviewable:true,uploadStatus:"quarantined",scanStatus:"rejected"})};
  const handler=createHandler({repository,auth:{requireAdmin:async()=>({userId:"admin-1"})},
    security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}});
  const url="/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/review";
  const result=await handler(event("POST",url,{decision:"rejected",note:"Проверка файла"}));
  assert.equal(result.statusCode,409);
  assert.equal(JSON.parse(result.body).error,"DOCUMENT_VERSION_NOT_READY_FOR_REVIEW");
});
test("admin document publication commits availability and defers quarantine cleanup until storage safety is confirmed", async () => {
  const calls=[];
  const repository={
    ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_args, operation) => ({locked:true,result:await operation()}),
    getDocumentPublicationIntent:async args=>{
      assert.deepEqual(args,{documentId:"11111111-1111-4111-8111-111111111111",versionId:"22222222-2222-4222-8222-222222222222"});
      return {sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
        destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
        contentLength:1024,sha256Hex:"b02735c91d83924b5a2508fb13f20c7dc8f47f95ae964da45dc25ceffd90f0f9",uploadStatus:"quarantined"};
    },
    markDocumentVersionAvailable:async args=>{calls.push({type:"database",args});return {published:true};}
  };
  const storage={enabled:true,
    promoteQuarantinedObject:async args=>{calls.push({type:"copy",args});return {sourceRetained:true};},
    deleteObject:async args=>{calls.push({type:"cleanup",args});return {deleted:true};}
  };
  const url="/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/publish";
  const denied=await createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>null}})(event("POST",url));
  assert.equal(denied.statusCode,401);
  assert.equal(calls.length,0);
  const result=await createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>({userId:"admin-1"})}})(event("POST",url));
  assert.equal(result.statusCode,200);
  assert.equal(JSON.parse(result.body).uploadStatus,"available");
  assert.equal(JSON.parse(result.body).cleanupPending,true);
  assert.deepEqual(calls.map(x=>x.type),["copy","database"]);
  assert.equal(calls[0].args.expectedSha256Hex,"b02735c91d83924b5a2508fb13f20c7dc8f47f95ae964da45dc25ceffd90f0f9");
  assert.equal(calls[1].args.publishedStorageKey,"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222");
});

test("document publication returns conflict without touching storage when another publisher owns the lock", async () => {
  let publicationReads=0,storageCalls=0;
  const repository={
    ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async()=>({locked:false}),
    getDocumentPublicationIntent:async()=>{publicationReads++;return {};},
    markDocumentVersionAvailable:async()=>{throw new Error("must not run");}
  };
  const storage={
    enabled:true,
    promoteQuarantinedObject:async()=>{storageCalls++;},
    deleteObject:async()=>{storageCalls++;}
  };
  const url="/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/publish";
  const result=await createHandler({repository,storage,security:testSecurity,
    auth:{requireAdmin:async()=>({userId:"admin-1"})}})(event("POST",url));
  assert.equal(result.statusCode,409);
  assert.equal(JSON.parse(result.body).error,"DOCUMENT_PUBLICATION_IN_PROGRESS");
  assert.equal(publicationReads,0);
  assert.equal(storageCalls,0);
});

test("repeated publication is idempotent and defers quarantine cleanup to the guarded worker", async () => {
  const calls = [];
  const repository = {
    ready: true, insertApplication: async x => x, insertLead: async x => x,
    withDocumentPublicationLock: async (_args, operation) => ({locked:true,result:await operation()}),
    getDocumentPublicationIntent: async () => ({
      available: true,
      sourceObjectKey: "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey: "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      contentLength: 1024, uploadStatus: "available"
    }),
    markDocumentVersionAvailable: async () => { calls.push("database"); return { published: true, alreadyPublished: true }; }
  };
  const storage = {
    enabled: true,
    promoteQuarantinedObject: async () => { calls.push("copy"); },
    deleteObject: async args => { calls.push(["cleanup", args.objectKey]); return { deleted: true }; }
  };
  const url = "/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/publish";
  const result = await createHandler({ repository, storage, security: testSecurity,
    auth: { requireAdmin: async () => ({ userId: "admin-1" }) } })(event("POST", url));
  assert.equal(result.statusCode, 200);
  assert.equal(JSON.parse(result.body).uploadStatus, "available");
  assert.equal(JSON.parse(result.body).cleanupPending,true);
  assert.deepEqual(calls, []);
});

test("document publication keeps retryable quarantine copy when database commit fails", async () => {
  let cleanupCalls=0;
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_args, operation) => ({locked:true,result:await operation()}),
    getDocumentPublicationIntent:async()=>({sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",contentLength:1024}),
    markDocumentVersionAvailable:async()=>{throw new Error("database unavailable");}};
  const storage={enabled:true,promoteQuarantinedObject:async()=>({sourceRetained:true}),
    deleteObject:async()=>{cleanupCalls++;}};
  const handler=createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>({userId:"admin-1"})}});
  const result=await handler(event("POST","/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/publish"));
  assert.equal(result.statusCode,500);
  assert.equal(cleanupCalls,0);
});

test("document publication reports deferred cleanup without revoking committed availability", async () => {
  const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock: async (_args, operation) => ({locked:true,result:await operation()}),
    getDocumentPublicationIntent:async()=>({sourceObjectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
      destinationObjectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",contentLength:1024}),
    markDocumentVersionAvailable:async()=>({published:true})};
  const storage={enabled:true,promoteQuarantinedObject:async()=>({sourceRetained:true}),
    deleteObject:async()=>{throw new Error("cleanup unavailable");}};
  const result=await createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>({userId:"admin-1"})}})(
    event("POST","/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/publish"));
  assert.equal(result.statusCode,200);
  assert.equal(JSON.parse(result.body).cleanupPending,true);
});
test("document download issues a short-lived URL only after role scope and audit grant",async()=>{
 const calls=[];
 const document={documentId:"11111111-1111-4111-8111-111111111111",leadId:"33333333-3333-4333-8333-333333333333",
  partnerId:"partner-1",companyId:"company-1",category:"company_estimate",audience:"assigned_parties_and_admin",
  deletedAt:null,currentVersion:{versionId:"22222222-2222-4222-8222-222222222222",uploadStatus:"available",scanStatus:"clean",reviewStatus:"approved"}};
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  getDocumentDownloadIntent:async args=>{calls.push(["lookup",args]);return {document,objectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",filename:"estimate.pdf",contentType:"application/pdf"};},
  recordDocumentAccessGrant:async args=>{calls.push(["audit",args]);return {granted:true};}};
 const storage={enabled:true,createPrivateDownloadUrl:async args=>{calls.push(["sign",args]);return {downloadUrl:"https://private.example/signed",expiresAt:"2026-12-18T12:01:00.000Z"};}};
 const handler=createHandler({repository,storage,security:testSecurity,auth:{requireRole:async()=>({userId:"partner-user",role:"partner",partnerId:"partner-1",status:"active"})}});
 const result=await handler(event("GET","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/download"));
 assert.equal(result.statusCode,200);
 assert.equal(JSON.parse(result.body).downloadUrl,"https://private.example/signed");
 assert.deepEqual(calls.map(x=>x[0]),["lookup","sign","audit"]);
 assert.equal(calls[1][1].authorized,true);
 assert.equal(calls[1][1].expiresInSeconds,60);
 assert.equal(calls[2][1].actorRole,"partner");
 assert.equal(calls[2][1].actorSubject,"partner-user");
});

test("document download hides cross-tenant documents and never signs their storage key",async()=>{
 let signed=0,audited=0;
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  getDocumentDownloadIntent:async()=>({notFound:true}),
  recordDocumentAccessGrant:async()=>{audited++;return {granted:true};}};
 const storage={enabled:true,createPrivateDownloadUrl:async()=>{signed++;return {downloadUrl:"https://private.example/signed",expiresAt:"later"};}};
 const handler=createHandler({repository,storage,security:testSecurity,auth:{requireRole:async()=>({userId:"partner-user",role:"partner",partnerId:"partner-other",status:"active"})}});
 const result=await handler(event("GET","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/download"));
 assert.equal(result.statusCode,404);
 assert.equal(signed,0);
 assert.equal(audited,0);
});

test("admin document download requires admin authentication and audits the grant",async()=>{
 let signed=0,audited=0;
 const document={documentId:"11111111-1111-4111-8111-111111111111",leadId:null,partnerId:null,companyId:null,
  category:"company_registration",audience:"admin_only",deletedAt:null,
  currentVersion:{versionId:"22222222-2222-4222-8222-222222222222",uploadStatus:"available",scanStatus:"clean",reviewStatus:"approved"}};
 const repository={ready:true,insertApplication:async x=>x,insertLead:async x=>x,
  getDocumentDownloadIntent:async()=>({document,objectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",filename:"file.pdf",contentType:"application/pdf"}),
  recordDocumentAccessGrant:async()=>{audited++;return {granted:true};}};
 const storage={enabled:true,createPrivateDownloadUrl:async()=>{signed++;return {downloadUrl:"https://private.example/signed",expiresAt:"later"};}};
 const denied=await createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>null}})(
  event("GET","/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/download"));
 assert.equal(denied.statusCode,401);
 assert.equal(signed,0);
 const allowed=await createHandler({repository,storage,security:testSecurity,auth:{requireAdmin:async()=>({userId:"admin-user"})}})(
  event("GET","/admin/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/download"));
 assert.equal(allowed.statusCode,200);
 assert.equal(signed,1);
 assert.equal(audited,1);
});

test("concurrent upload cleanup lock prevents document completion from reading or scanning the object", async () => {
  let inspected=false,scanned=false,finalized=false;
  const repository={
    ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async()=>({locked:false}),
    getDocumentUploadIntent:async()=>{throw new Error("must not read while lock is busy");},
    completeDocumentUpload:async()=>{finalized=true;return {completed:true};}
  };
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>{inspected=true;return {contentLength:1024};}};
  const scanner={enabled:true,scanQuarantineObject:async()=>{scanned=true;return {status:"clean",sha256Hex:"a".repeat(64),detectedContentType:"application/pdf"};}};
  const res=await createHandler({repository,auth,storage,scanner,security:{encrypt:x=>x,contactHash:x=>x,hashOpaque:x=>x}})(
    event("POST","/documents/11111111-1111-4111-8111-111111111111/versions/22222222-2222-4222-8222-222222222222/complete-upload")
  );
  assert.equal(res.statusCode,409);
  assert.equal(JSON.parse(res.body).error,"DOCUMENT_UPLOAD_OPERATION_IN_PROGRESS");
  assert.equal(inspected,false);
  assert.equal(scanned,false);
  assert.equal(finalized,false);
});


test("commission settlement ledger endpoints are admin-only and keep customer payments out of the flow", async () => {
  const calls = [];
  const repository = {
    ready: true,
    insertApplication: async value => value,
    insertLead: async value => value,
    listAdminCommissionSettlements: async () => ({ available: true, settlements: [{ leadId: "11111111-1111-4111-8111-111111111111", poolDue: 6000, poolReceived: 6000 }] }),
    recordCompanyCommissionReceipt: async value => { calls.push({ kind: "companyReceipt", value }); return { receiptId: "receipt-1", ...value }; },
    recordPartnerCommissionDistribution: async value => { calls.push({ kind: "partnerDistribution", value }); return { distributionId: "distribution-1", ...value }; }
  };
  const security = {
    encrypt: value => "encrypted:" + value,
    contactHash: value => "contact:" + value,
    hashOpaque: value => "hash:" + value
  };
  const denied = createHandler({ repository, security, auth: { requireAdmin: async () => null } });
  const deniedResult = await denied(event("GET", "/admin/commission-settlements"));
  assert.equal(deniedResult.statusCode, 401);

  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => ({ userId: "admin-1" }) } });
  const list = await handler(event("GET", "/admin/commission-settlements"));
  assert.equal(list.statusCode, 200);
  assert.equal(JSON.parse(list.body).available, true);
  assert.equal(JSON.parse(list.body).settlements[0].poolDue, 6000);

  const leadId = "11111111-1111-4111-8111-111111111111";
  const paymentDate = currentDateInTimeZone();
  const receipt = await handler(event("POST", `/admin/leads/${leadId}/commission-receipts`, {
    amount: "6000.00", paymentDate, reference: "company-pool-transfer-001"
  }));
  assert.equal(receipt.statusCode, 201);
  assert.equal(calls[0].kind, "companyReceipt");
  assert.equal(calls[0].value.leadId, leadId);
  assert.equal(calls[0].value.referenceCipher, "encrypted:company-pool-transfer-001");
  assert.equal(calls[0].value.referenceHash, "hash:company-pool-transfer-001");

  const distribution = await handler(event("POST", `/admin/leads/${leadId}/partner-distributions`, {
    amount: "2000", paymentDate, reference: "partner-transfer-001"
  }));
  assert.equal(distribution.statusCode, 201);
  assert.equal(calls[1].kind, "partnerDistribution");
  assert.equal(calls[1].value.amount, 2000);
  assert.equal(calls[1].value.referenceCipher, "encrypted:partner-transfer-001");

  const invalid = await handler(event("POST", `/admin/leads/${leadId}/commission-receipts`, {
    amount: "1.001", paymentDate, reference: "bad-precision"
  }));
  assert.equal(invalid.statusCode, 400);
  assert.equal(calls.length, 2);
});

test("commission receipt and partner distribution writes reject non-admin callers before ledger access", async () => {
  let writes = 0;
  const repository = {
    ready: true,
    insertApplication: async value => value,
    insertLead: async value => value,
    recordCompanyCommissionReceipt: async () => { writes += 1; throw new Error("receipt ledger must not be called"); },
    recordPartnerCommissionDistribution: async () => { writes += 1; throw new Error("distribution ledger must not be called"); }
  };
  const security = {
    encrypt: value => "encrypted:" + value,
    contactHash: value => "contact:" + value,
    hashOpaque: value => "hash:" + value
  };
  const handler = createHandler({ repository, security, auth: { requireAdmin: async () => null } });
  const leadId = "11111111-1111-4111-8111-111111111111";
  const paymentDate = currentDateInTimeZone();
  for (const [path, body] of [
    [`/admin/leads/${leadId}/commission-receipts`, { amount: "100.00", paymentDate, reference: "company-transfer-123" }],
    [`/admin/leads/${leadId}/partner-distributions`, { amount: "50.00", paymentDate, reference: "partner-transfer-123" }]
  ]) {
    const response = await handler(event("POST", path, body));
    assert.equal(response.statusCode, 401);
    assert.equal(JSON.parse(response.body).error, "ADMIN_AUTH_REQUIRED");
  }
  assert.equal(writes, 0);
});


test("admin cannot substitute a free-text attestation for independent client identity verification",async()=>{
 const leadId="123e4567-e89b-42d3-a456-426614174000";
 const companyId="223e4567-e89b-42d3-a456-426614174000";
 let assignment;
 const repository={ready:true,insertApplication:async()=>({}),insertLead:async()=>({}),
  assignLeadToCompany:async(...args)=>(assignment=args,{companyConsentIdentityUnverified:true})};
 const auth={requireAdmin:async()=>({userId:"admin-user"})};
 const handler=createHandler({repository,auth,security:testSecurity,personalDataIntakeEnabled:true});
 const res=await handler(event("PATCH",`/admin/leads/${leadId}/company`,{
  companyId,consentEvidenceConfirmed:true,consentEvidenceReference:"Signed paper consent, original retained by partner"
 }));
 assert.equal(res.statusCode,409);
 assert.equal(JSON.parse(res.body).error,"CLIENT_IDENTITY_VERIFICATION_REQUIRED");
 assert.equal(assignment[0],leadId);
 assert.equal(assignment[1],companyId);
 assert.equal(Object.hasOwn(assignment[2],"consentEvidenceConfirmed"),false);
});

test("partner cannot submit client personal data before client-origin electronic consent flow exists",async()=>{
 let inserted=false;
 const repository={ready:true,insertApplication:async()=>({}),insertLead:async()=>{inserted=true;}};
 const auth={requirePartner:async()=>({partnerId:"partner-1",status:"active"})};
 const handler=createHandler({repository,auth,security:testSecurity});
 const res=await handler(event("POST","/partner-leads",{
  clientName:"Synthetic Client",clientPhone:"+79990000002",consent:true,consentVersion:"partner-referral-consent-v3"
 }));
 assert.equal(res.statusCode,503);
 assert.equal(JSON.parse(res.body).error,"CLIENT_CONSENT_FLOW_NOT_CONFIGURED");
 assert.equal(inserted,false);
});


test("public partner and referral intake fails closed when personal-data readiness is not enabled",async()=>{
 const repository={ready:true,insertApplication:async()=>{throw new Error("must not store")},insertLead:async()=>{throw new Error("must not store")}};
 const handler=createHandlerImplementation({repository,security:testSecurity,personalDataIntakeEnabled:false,
   auth:{requirePartner:async()=>({partnerId:"partner-1",status:"active"})}});
 const application=await handler(event("POST","/partner-applications",{
  name:"Synthetic",contact:"+79990000001",email:"synthetic@example.test",city:"Тест",role:"agent",
  consent:true,consentVersion:"partner-application-consent-v2"
 }));
 assert.equal(application.statusCode,503);
 assert.equal(JSON.parse(application.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 const lead=await handler(event("POST","/partner-leads",{
  clientName:"Synthetic Client",clientPhone:"+79990000002",consent:true,consentVersion:"partner-referral-consent-v3"
 }));
 assert.equal(lead.statusCode,503);
 assert.equal(JSON.parse(lead.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
});

test("company account creation remains disabled while personal-data intake readiness is closed", async () => {
  let created = false;
  const repository = {
    ready: true,
    insertApplication: async value => value,
    insertLead: async value => value,
    createCompany: async value => { created = true; return value; }
  };
  const res = await createHandler({
    personalDataIntakeEnabled: false,
    repository,
    emailAuth: { ready: true },
    auth: { requireAdmin: async () => ({ userId: "admin-1" }) },
    security: { encrypt: value => value, contactHash: value => value, hashOpaque: value => value }
  })(event("POST", "/admin/companies", {
    name: "Synthetic company",
    email: "company@example.test",
    phone: "+79990000000",
    password: "A-strong-password",
    inn: "7707083893",
    representativeName: "Synthetic Representative"
  }));
  assert.equal(res.statusCode, 503);
  assert.equal(JSON.parse(res.body).error, "PERSONAL_DATA_INTAKE_DISABLED");
  assert.equal(created, false);
});


test("administrator publication queues a private copied object when consent is revoked before DB publication",async()=>{
  const documentId="11111111-1111-4111-8111-111111111111";
  const versionId="22222222-2222-4222-8222-222222222222";
  const destinationObjectKey=`documents/${documentId}/${versionId}`;
  const calls=[];
  const repository={
    ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()}),
    getDocumentPublicationIntent:async()=>({sourceObjectKey:`quarantine/${documentId}/${versionId}`,
      destinationObjectKey,contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"clean",uploadStatus:"quarantined"}),
    markDocumentVersionAvailable:async()=>({consentRevoked:true}),
    enqueueOrphanedPublishedObject:async value=>{calls.push(["queue",value]);return {queued:true};},
    markOrphanedPublishedObjectCleaned:async()=>({cleaned:true}),
    recordOrphanedPublishedObjectCleanupFailure:async()=>({recorded:true})
  };
  const storage={enabled:true,promoteQuarantinedObject:async value=>{calls.push(["copy",value]);},
    deleteObject:async value=>{calls.push(["delete",value]);throw Object.assign(new Error("temporary"),{code:"STORAGE_TEMPORARY_FAILURE"});}};
  const url=`/admin/documents/${documentId}/versions/${versionId}/publish`;
  const result=await createHandler({repository,storage,security:testSecurity,
    auth:{requireAdmin:async()=>({userId:"admin-1"})}})(event("POST",url));
  assert.equal(result.statusCode,409);
  assert.equal(JSON.parse(result.body).error,"CLIENT_CONSENT_REVOKED");
  assert.equal(JSON.parse(result.body).cleanupPending,true);
  assert.deepEqual(calls.map(x=>x[0]),["copy","queue"]);
  assert.equal(calls[1][1].objectKey,destinationObjectKey);
});


test("automatic upload completion queues copied object cleanup when consent is revoked before publication",async()=>{
  const documentId="11111111-1111-4111-8111-111111111111";
  const versionId="22222222-2222-4222-8222-222222222222";
  const destinationObjectKey=`documents/${documentId}/${versionId}`;
  const calls=[];
  const repository={
    ready:true,insertApplication:async x=>x,insertLead:async x=>x,
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()}),
    getDocumentUploadIntent:async()=>({documentId,versionId,leadId:"lead-1",objectKey:`quarantine/${documentId}/${versionId}`,
      contentType:"application/pdf",contentLength:1024,uploadStatus:"pending_upload"}),
    completeDocumentUpload:async()=>({completed:true,scanStatus:"clean"}),
    getDocumentPublicationIntent:async()=>({sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey,
      contentLength:1024,sha256Hex:"a".repeat(64),scanStatus:"clean",uploadStatus:"quarantined"}),
    markDocumentVersionAvailable:async()=>({consentRevoked:true}),
    enqueueOrphanedPublishedObject:async value=>{calls.push(["queue",value]);return {queued:true};},
    markOrphanedPublishedObjectCleaned:async()=>({cleaned:true}),
    recordOrphanedPublishedObjectCleanupFailure:async()=>({recorded:true})
  };
  const auth={requirePartner:async()=>({partnerId:"partner-1",userId:"user-1",status:"active"})};
  const storage={enabled:true,inspectQuarantineObject:async()=>({contentLength:1024,contentType:"application/pdf"}),
    promoteQuarantinedObject:async value=>{calls.push(["copy",value]);},
    deleteObject:async value=>{calls.push(["delete",value]);throw Object.assign(new Error("temporary"),{code:"STORAGE_TEMPORARY_FAILURE"});}};
  const scanner={enabled:true,scanQuarantineObject:async()=>({status:"clean",sha256Hex:"a".repeat(64),detectedContentType:"application/pdf"})};
  const result=await createHandler({repository,auth,storage,scanner,security:testSecurity})(
    event("POST",`/documents/${documentId}/versions/${versionId}/complete-upload`));
  assert.equal(result.statusCode,409);
  assert.equal(JSON.parse(result.body).error,"CLIENT_CONSENT_REVOKED");
  assert.equal(JSON.parse(result.body).cleanupPending,true);
  assert.deepEqual(calls.map(x=>x[0]),["copy","queue"]);
});
