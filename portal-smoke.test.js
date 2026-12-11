import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const portals = [
  { file: "partner.html", apiName: "API_BASE", guards: ["if(!API_BASE)", "window.PLASTER_API_BASE"] },
  { file: "admin.html", apiName: "API", guards: ["if(!API)", "window.PLASTER_API_BASE"] },
  { file: "company.html", apiName: "API", guards: ["if(!API)", "window.PLASTER_API_BASE"] }
];

const apiConfig = fs.readFileSync(new URL("./api-config.js", import.meta.url), "utf8");

for (const portal of portals) {
  test(portal.file + " loads shared API config before portal logic", () => {
    const html = fs.readFileSync(new URL("./" + portal.file, import.meta.url), "utf8");
    const configScript = html.indexOf('<script src="./api-config.js"></script>');
    const inlineScript = html.indexOf("<script>", html.indexOf("</head>"));
    assert.notEqual(configScript, -1, "portal must load the shared API config");
    assert.notEqual(inlineScript, -1, "portal inline script is required");
    assert.ok(configScript < inlineScript, "API config must execute before portal code");
    assert.ok(apiConfig.includes('window.PLASTER_API_BASE = "https://plaster-demo.ethiodeploy.app";'), "shared API origin must be configured");
    assert.ok(apiConfig.includes("root.PLASTER_API_BASE = parsed.origin;"), "shared API config must normalize the origin");
    assert.ok(html.includes("String(window.PLASTER_API_BASE||\"\")"), "portal must read shared API config");
    assert.ok(html.includes("if(!" + portal.apiName + ")"), "portal must fail closed when API is empty");
    for (const guard of portal.guards.filter(guard => guard !== "window.PLASTER_API_BASE")) assert.ok(html.includes(guard), "missing safety guard: " + guard);
  });
}

test("partner portal hides the stale API setup notice when the shared API origin is configured", () => {
  const html = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  assert.ok(html.includes('if(API_BASE) $("#configNotice").classList.add("hidden");'));
  assert.ok(html.includes('else $("#configNotice").classList.remove("hidden");'));
  assert.ok(html.indexOf("const $=s=>document.querySelector(s);") < html.indexOf('if(API_BASE) $("#configNotice").classList.add("hidden");'), "query helper must be initialized before it is used");
});


for (const portal of ["admin.html","partner.html","company.html"]) {
  test(portal+" refreshes notifications while visible and on returning to the tab",()=>{
    const html=fs.readFileSync(new URL("./"+portal,import.meta.url),"utf8");
    assert.ok(html.includes('document.addEventListener("visibilitychange",()=>{if(!document.hidden)obNotifyLoad()})'),
      "notifications must refresh when the user returns to a visible tab");
    assert.ok(html.includes('window.setInterval(()=>{if(!document.hidden)obNotifyLoad()},60000)'),
      "notifications must refresh every 60 seconds only while the page is visible");
  });
}

for (const portal of ["admin.html","partner.html","company.html"]) {
  test(portal+" hides mark-all-read when there are no unread notifications",()=>{
    const html=fs.readFileSync(new URL("./"+portal,import.meta.url),"utf8");
    assert.ok(html.includes('id="obNotifyReadAll"'),"notification inbox must expose a mark-all-read action");
    assert.ok(html.includes('document.getElementById("obNotifyReadAll").hidden=!(data.unreadCount>0);'),
      "mark-all-read must only appear while unread notifications exist");
  });
}

test("admin panel has no first-admin setup UI or bootstrap client flow", () => {
  const html = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  for (const forbidden of ["showBootstrapBtn", "bootstrapPanel", "bootstrapForm", "bootstrapSubmit", "/admin/bootstrap", "Первичная настройка"]) {
    assert.ok(!html.includes(forbidden), "permanent admin panel must not expose: " + forbidden);
  }
});


test("all role notification panels fit dynamic mobile viewport height", () => {
  for (const file of ["partner.html", "company.html", "admin.html"]) {
    const html = fs.readFileSync(new URL("./" + file, import.meta.url), "utf8");
    assert.ok(html.includes("@supports (height: 1dvh){.ob-notify-panel{max-height:min(70dvh,560px)}}"),
      file + " notification panel must use dynamic viewport height where supported");
    assert.ok(html.includes("env(safe-area-inset-bottom)"),
      file + " must keep notification controls clear of the mobile safe area");
  }
});

test("admin partner finance card handles leads without commission terms", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(admin.includes('Number(t?.estimateAmount)>0?money(t.estimateAmount):"Не утверждена"'),
    "finance card must render the estimate safely when commission terms are not configured");
  assert.ok(admin.includes("if(t)deal.append("),
    "commission-only contract details must remain conditional");
  assert.ok(admin.includes("Комиссионные условия для этой рекомендации пока не настроены."),
    "leads without commission terms must show a clear empty state");
});

test("admin commission setup sends the mandatory 8 percent advance threshold", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const repository = fs.readFileSync(new URL("./backend/functions/api/postgres-repository.js", import.meta.url), "utf8");
  assert.ok(admin.includes('customerAdvanceRequired:(Math.round(Number(estimate)*8)/100).toFixed(2)'),
    "admin API payload must include the 8 percent threshold in kopeks");
  assert.ok(repository.includes("const customerAdvanceRequired=Math.round(Number(terms.estimateAmount)*8)/100"),
    "repository must enforce the threshold independently of client input");
});


test("admin login does not expose API origin or redundant success banner", () => {
  const html = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(!html.includes('id="apiNotice"'), "API notice must not be shown on login");
  assert.ok(!html.includes('$("apiNotice")'), "API origin must not be rendered in login UI");
  assert.ok(!html.includes('notice("Вход выполнен. Данные поступают из серверного API."'), "successful login must not show redundant green banner");
  assert.ok(html.includes("Сумма договора / утверждённая смета"), "contract amount must be tied to the approved estimate");
  assert.ok(html.includes("Комиссионная база (утверждённая смета; дополнительные работы не учитываются)"), "commission base must exclude extra work");
});


for (const portal of [
  {file:"admin.html",logoutId:"logoutBtn",title:"Выйти из административной панели?"},
  {file:"partner.html",logoutId:"logout",title:"Выйти из кабинета OBEKTIKA?"},
  {file:"company.html",logoutId:"logoutButton",title:"Выйти из кабинета компании?"}
]) {
  test(portal.file+" uses custom iOS-style destructive logout confirmation",()=>{
    const html=fs.readFileSync(new URL("./"+portal.file,import.meta.url),"utf8");
    assert.ok(html.includes("function plasterConfirm("),"custom confirmation helper must exist");
    assert.ok(html.includes("plaster-confirm::backdrop"),"custom modal backdrop styling must exist");
    assert.ok(html.includes('id="'+portal.logoutId+'"'),"logout control must exist");
    assert.ok(html.includes(portal.title),"logout prompt must identify the cabinet");
    assert.ok(html.includes('confirmText:"Выйти"'),"confirmation action must be explicitly labeled");
    assert.ok(!html.includes('window.confirm("'+portal.title),"logout must not use a browser-native confirm");
    assert.ok(html.includes(".is-destructive{background:#ff3b30"),"destructive confirmation must use iOS red");
  });
}

test("company deal report accepts today or future payment dates and refreshes after submit", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  const paymentDateStart = html.indexOf('if(name==="paymentDate"){');
  const paymentDateEnd = html.indexOf("wrap.append(input)", paymentDateStart);
  assert.notEqual(paymentDateStart, -1, "company report must configure the payment date field");
  assert.notEqual(paymentDateEnd, -1, "payment date field configuration must be complete");
  const paymentDateRule = html.slice(paymentDateStart, paymentDateEnd);
  assert.ok(paymentDateRule.includes("input.min=today"), "payment date must not be backdated");
  assert.ok(!paymentDateRule.includes("input.max=today"), "future payment dates must remain selectable");
  assert.ok(html.includes('await Promise.all([loadLeads(),loadCompanyReports()]);status("Отчёт отправлен и ожидает проверки администратора.")'), "after submitting a report the company must see refreshed lead and report history");
  assert.ok(html.includes("Даты договора, приёмки и оплаты указываются только сегодняшние или будущие"), "company UI must explain the no-backdating rule");
  assert.ok(html.includes("Фактически полученная предоплата / оплата, ₽"), "company UI must clearly identify the customer advance field");
  assert.ok(html.includes("Минимальный порог для открытия первой выплаты партнёру — 8%"), "company UI must explain the minimum advance threshold");
  assert.match(html,/if\s*\(Number\(body\.paymentAmount\)>0&&body\.contractAmount===undefined\)/, "a payment report must include the main contract amount");
});


test("partner dashboard distinguishes paid deals from partner payouts and summarizes payout ledger",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes('<span>Оплаченные сделки</span>'),"lead count must not be confused with commission transfers");
  assert.ok(html.includes('id="partnerPayoutSummary"'),"partner must see a payout summary");
  assert.ok(html.includes('["Уже выплачено",totalPaid]'),"summary must show actual paid partner installments");
  assert.ok(html.includes('["Ожидает выплаты",readyToPay]'),"summary must separate installments eligible for payment");
  assert.ok(html.includes('["Остаток комиссии",totalRemaining]'),"summary must show the remaining partner commission");
  assert.ok(html.includes('c.installments.filter(i=>i.status==="payable")'),"eligible amount must come only from payable partner installments");
  assert.ok(html.includes("Остаток, ожидающий выполнения условий:"),"summary must distinguish conditional remainder");
  assert.ok(html.includes("Комиссия администратора и его доход не отображаются."),"partner portal must explicitly hide administrator earnings");
});


test("partner payout explanation states the fixed 8 percent advance trigger",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes("аванса не менее 8% от утверждённой сметы"),
    "partner must see the exact minimum customer advance that unlocks the first 50 percent installment");
  assert.ok(html.includes("полной оплаты по основному договору"),
    "partner must see that the second installment requires full payment under the main contract");
});

test("company closeout checkboxes and monetary report inputs are mobile accessible", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes('el("label","report-field report-check")'),
    "closeout confirmations must render as compact horizontal checkbox rows");
  assert.ok(html.includes(".report-check input{width:20px;min-width:20px;min-height:20px;"),
    "checkboxes must not expand to full-width text inputs on mobile");
  assert.ok(html.includes('input.setAttribute("aria-label","Дата оплаты — сегодня или будущая дата")'),
    "payment date must have a valid accessible name without a dangling describedby reference");
  assert.ok(html.includes('input.inputMode="decimal"'),
    "monetary report fields must request a decimal keypad on mobile");
});

test("company object closure requires completed work and full final payment", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes("function createClosureForm(lead)"));
  assert.ok(html.includes("workCompleted"));
  assert.ok(html.includes("finalPaymentReceived"));
  assert.ok(html.includes('status:"paid"'));
  assert.ok(html.includes("работы на объекте завершены"));
  assert.ok(html.includes("остаток оплаты по основному договору получен полностью"));
});

test("partner and company contact fields are present and encrypted schema migration exists", () => {
  const partner = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const migration = fs.readFileSync(new URL("./backend/migrations/20261209_company_phone_client_email.sql", import.meta.url), "utf8");
  assert.ok(partner.includes('id="clientEmail"'));
  assert.ok(partner.includes('clientEmail:$("#clientEmail").value.trim()'));
  assert.ok(admin.includes('id="companyPhone"'));
  assert.ok(admin.includes('phone:$("companyPhone").value.trim()'));
  assert.ok(admin.includes('field("Email клиента",l.clientEmail)'));
  assert.ok(migration.includes("company_phone_cipher"));
  assert.ok(migration.includes("client_email_cipher"));
});


for (const portal of ["admin.html", "partner.html", "company.html"]) {
  test(portal + " notification panel is keyboard accessible", () => {
    const html = fs.readFileSync(new URL("./" + portal, import.meta.url), "utf8");
    assert.ok(html.includes('aria-controls="obNotifyPanel"'),
      "notification toggle must identify the panel it controls");
    assert.ok(html.includes('id="obNotifyPanel" aria-label="Центр уведомлений"'),
      "notification panel must have an accessible name");
    assert.ok(html.includes('event.key==="Escape"&&!obNotifyPanel.hidden'),
      "Escape must close the open notification panel");
    assert.ok(html.includes('obNotifyToggle.focus()'),
      "focus must return to the notification toggle after closing with Escape");
  });

  test(portal + " anchors notifications above the mobile safe-area and opens the panel upward", () => {
    const html = fs.readFileSync(new URL("./" + portal, import.meta.url), "utf8");
    assert.ok(html.includes("bottom:calc(14px + env(safe-area-inset-bottom))"),
      "notification control must respect the device bottom safe area");
    assert.ok(html.includes(".ob-notify-panel{position:absolute;right:0;bottom:48px;top:auto;"),
      "notification panel must open upward from its fixed control");
    assert.ok(html.includes("width:min(360px,calc(100vw - 32px))"),
      "notification panel must fit narrow mobile viewports");
  });
}

test("notification actions open the correct role-specific workspace section", () => {
  const partner = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  assert.ok(partner.includes('item.eventType?.startsWith("commission.")?"partner.html#partnerCommission":"partner.html#leadList"'));
  assert.ok(partner.includes('id="partnerCommission"'));
  assert.ok(partner.includes('id="leadList"'));

  const company = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(company.includes('"/company/leads":"company.html#leads"'));
  assert.ok(company.includes('"/company/reports":"company.html#companyReportHistoryPanel"'));
  assert.ok(company.includes('id="leads"'));
  assert.ok(company.includes('id="companyReportHistoryPanel"'));

  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(admin.includes('"/admin/leads":"admin.html?section=leads"'));
  assert.ok(admin.includes('"/admin/company-reports":"admin.html?section=reports"'));
  assert.ok(admin.includes('new URLSearchParams(location.search).get("section")'));
  assert.ok(admin.includes('document.querySelector(\'[data-tab="\'+requestedSection+\'"]\')?.click()'));
  assert.ok(admin.includes('data-tab="leads"'));
  assert.ok(admin.includes('data-tab="reports"'));
});

for (const portal of ["admin.html","partner.html","company.html"]) {
  test(portal+" prevents overlapping notification refresh requests",()=>{
    const html=fs.readFileSync(new URL("./"+portal,import.meta.url),"utf8");
    assert.ok(html.includes("let obNotifyLoading=false;"),"notification refresh must have a shared in-flight guard");
    assert.match(html,/if\s*\(obNotifyLoading\)\s*return;/,"concurrent refreshes must be skipped");
    assert.match(html,/obNotifyLoading=true;/,"refresh must set its in-flight guard before awaiting");
    assert.match(html,/finally\s*\{\s*obNotifyLoading=false;?\s*\}/,"the in-flight guard must always reset");
  });
}


test("company portal explains and enforces the representative-verification gate",()=>{
 const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
 assert.ok(company.includes("companyRepresentativeVerified"));
 assert.ok(company.includes("Доступ к клиентским заявкам откроется после подтверждения полномочий представителя"));
 assert.ok(company.includes("История отчётов станет доступна после подтверждения полномочий представителя"));
});


test("company portal distinguishes rejected, unverified and pending representative states",()=>{
 const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
 assert.ok(company.includes("Администратор отклонил подтверждение полномочий"));
 assert.ok(company.includes("Добавьте ИНН и сведения о представителе"));
 assert.ok(company.includes("Данные представителя ожидают проверки"));
});


test("shared account page supports email verification and password recovery", () => {
  const html = fs.readFileSync(new URL("./account.html", import.meta.url), "utf8");
  assert.ok(html.includes('<script src="./api-config.js"></script>'), "account page must use the shared API origin");
  for (const route of ["/auth/email/verify", "/auth/email/verification/resend", "/auth/password/forgot", "/auth/password/reset"])
    assert.ok(html.includes(route), "missing account action: " + route);
  assert.ok(html.includes('minlength="12"'), "password reset must enforce the minimum password length in the browser");
  assert.ok(html.includes("Все прежние сессии завершены"), "the user must be told that password reset ends old sessions");
  assert.ok(html.includes('action==="verify"') && html.includes('action==="reset"'), "the page must distinguish one-time verification and reset links");
  assert.ok(html.includes("new URLSearchParams(location.hash.slice(1))"), "one-time tokens must be read from fragments, not sent in HTTP query strings");
  assert.ok(html.includes("history.replaceState(null,\"\",location.pathname+location.search)"), "successful actions must remove one-time tokens from the address bar");
});


test("existing partner can attach and verify an email without losing the existing session", () => {
  const html = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  assert.ok(html.includes('id="partnerEmailForm"'));
  assert.ok(html.includes('id="partnerAccountEmail" type="email"'));
  assert.ok(html.includes('api("/auth/email/change"'));
  assert.ok(html.includes("Email станет единственным логином, телефон останется обязательным контактным реквизитом."));
  assert.ok(html.includes("Текущая сессия сохранится"));
});


test("company cabinet paginates assigned leads and report history through existing server filters",()=>{
 const html=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
 assert.ok(html.includes('id="companyLeadStatusFilter"'));
 assert.ok(html.includes('new URLSearchParams({limit:String(COMPANY_PAGE_SIZE),offset:String(companyLeadOffset)})'));
 assert.ok(html.includes('query.set("status",selectedStatus)'));
 assert.ok(html.includes('id="companyLeadPrev"')&&html.includes('id="companyLeadNext"'));
 assert.ok(html.includes('id="companyReportPrev"')&&html.includes('id="companyReportNext"'));
 assert.ok(html.includes('request("/company/reports?"+query)'));
 assert.ok(html.includes('textContent=from+"–"+to+" из "+companyLeadTotal'));
 assert.ok(html.includes('textContent=from+"–"+to+" из "+companyReportTotal'));
});

test("partner cabinet can progressively load beyond the first 100 recommendations",()=>{
 const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 assert.ok(html.includes('id="loadMoreLeads"'));
 assert.ok(html.includes('api("/partner/leads?limit="+PARTNER_PAGE_SIZE+"&offset="+offset)'));
 assert.ok(html.includes('cachedLeads=reset?next:cachedLeads.concat(next)'));
 assert.ok(html.includes('"Загружено "+cachedLeads.length+" из "+leadTotal+" рекомендаций.'));
 assert.ok(html.includes('$("#loadMoreLeads").hidden=cachedLeads.length>=leadTotal'));
});


for (const portal of [
  {file:"partner.html",panel:'id="partnerDocumentsPanel"',endpoint:'/partner/documents',refresh:'id="refreshPartnerDocuments"'},
  {file:"company.html",panel:'id="companyDocumentsPanel"',endpoint:'/company/documents',refresh:'id="refreshCompanyDocuments"'},
  {file:"admin.html",panel:'id="documentsTab"',endpoint:'/admin/documents',refresh:'id="reloadDocuments"'}
]) {
  test(portal.file+" exposes a read-only tenant-scoped document registry panel",()=>{
    const html=fs.readFileSync(new URL("./"+portal.file,import.meta.url),"utf8");
    assert.ok(html.includes(portal.panel),"document panel must exist");
    assert.ok(html.includes(portal.endpoint),"panel must call its role-scoped metadata endpoint");
    assert.ok(html.includes(portal.refresh),"panel must provide a refresh control");
    assert.ok(html.includes("DOCUMENT_REGISTRY_MIGRATION_REQUIRED"),"missing-migration state must be handled clearly");
    if(portal.file==="admin.html"){
      assert.ok(html.includes("Доступ к скачиванию регулируется отдельной проверкой прав")||html.includes("Публикация и скачивание остаются закрытыми"),
        "admin UI must distinguish publication from access authorization");
    }else{
      assert.ok(html.includes("Скачать можно только опубликованные версии"),
        "company UI must gate download controls to published versions");
      assert.ok(html.includes('"/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download'),
        "company UI must request a role-scoped download URL for the exact version");
    }
  });
}

test("admin document registry allows decisions only for quarantined clean pending versions",()=>{
  const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  assert.ok(html.includes('data-tab="documents"'));
  assert.ok(html.includes('id="documentReviewFilter"'));
  assert.ok(html.includes('reviewStatus:$(\"documentReviewFilter\").value'));
  assert.ok(html.includes("version.versionId"),
    "review UI must use the versionId field returned by the document registry DTO");
  assert.ok(html.includes('quarantined:"В карантине"')&&html.includes('available:"Опубликован"'),
    "document lifecycle states must be localized in the admin registry");
  assert.ok(html.includes('version.reviewStatus==="pending_review"&&version.uploadStatus==="quarantined"&&version.scanStatus==="clean"'),
    "review controls must require a pending review, quarantined upload and clean scan");
  assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/review"'),
    "decision must target the exact document version");
  assert.ok(html.includes('JSON.stringify({decision,note})'),
    "admin decision and note must be sent to the server");
  assert.ok(html.includes('note.maxLength=2000'),
    "review note must respect the server-side maximum length");
  assert.ok(html.includes('decision==="rejected"&&note.length<3'),
    "rejection must require a meaningful reason");
  assert.ok(html.includes('Одобрение не публикует файл и не открывает скачивание'),
    "approval must remain separate from publication and download");
  assert.ok(html.includes('await loadAdminDocuments()'),
    "the document queue must refresh after a successful decision");
  assert.ok(html.includes('limit:String(pageSize),offset:String(docOffset)'),
    "admin document queue must use server-side pagination");
  assert.ok(html.includes('docOffset>0&&docOffset>=docTotal'),
    "document queue must clamp the page when review decisions remove the last visible records");
  assert.ok(html.includes('id="adminDocumentPager"')&&html.includes('id="prevAdminDocuments"')&&html.includes('id="nextAdminDocuments"'),
    "document queue must expose accessible page status and navigation");
  assert.ok(html.includes('docOffset=0;loadAdminDocuments()'),
    "changing review filters must return to the first page");
});
test("admin document publication is available only after clean scan and explicit approval",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes('version.reviewStatus==="approved"&&version.uploadStatus==="quarantined"&&version.scanStatus==="clean"'),
  "publication control must require an approved, clean version still in quarantine");
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/publish"'),
  "publication must target the exact document version");
 assert.ok(html.includes("result.cleanupPending?"),
  "deferred quarantine cleanup must be reported separately from publication failure");
 assert.ok(html.includes('await loadAdminDocuments()'),
  "document queue must refresh after publication");
 assert.ok(html.includes("Публикация выполняется в закрытое хранилище"),
  "the admin UI must explain private publication and separate download authorization");
});
test("partner and company document download controls require an available exact version",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
 for(const [name,html,route] of [
  ["partner",partner,'"/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download'],
  ["company",company,'"/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download']
 ]){
  assert.ok(html.includes('version.uploadStatus==="available"&&version.versionId&&item.documentId'),name+" download control must require an available exact version");
  assert.ok(html.includes(route),name+" must request a version-scoped download route");
  assert.ok(html.includes("DOCUMENT_STORAGE_NOT_CONFIGURED"),name+" must explain that storage is not yet configured");
 }
});
test("admin document download is restricted to admin route and exact published version",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download'));
 assert.ok(html.includes('version.uploadStatus==="available"'));
});
