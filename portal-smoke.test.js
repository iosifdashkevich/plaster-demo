import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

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

test("partner completion status is labelled as completed work, not customer payment", async () => {
  const html = await readFile(new URL("./partner.html", import.meta.url), "utf8");
  assert.match(html, /<option value="paid">Объект завершён<\/option>/);
  assert.doesNotMatch(html, /<option value="paid">Оплачена<\/option>/);
});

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
  assert.ok(admin.includes("function partnerLeadFinance(lead,settlement)"),
    "partner finance card must use the current settlement projection");
  assert.ok(admin.includes("Number(settlement?.estimateAmount||lead.contractAmount||0)>0"),
    "approved estimate must remain visible even before commission terms are configured");
  assert.ok(admin.includes("if(!settlement){"),
    "missing settlement data must render a safe empty state");
  assert.ok(admin.includes("Комиссионные условия ещё не заданы либо новый реестр пока не подключён."),
    "leads without commission terms must show a clear empty state");
});

test("admin commission settlement separates platform entitlement from undistributed cash", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(admin.includes('field("Доля OBEKTIKA по условиям",money(Math.max(0,item.poolDue-item.partnerEntitlement)))'));
  assert.ok(admin.includes('field("Не распределено из поступившей комиссии (включая остаток партнёрской доли)",money(item.platformRetainedFromReceived))'));
  assert.ok(admin.includes('metric("Не распределено из поступившей комиссии",totals.retained)'));
  assert.ok(!admin.includes("Остаток платформы из полученной комиссии"));
  assert.ok(!admin.includes("Остаток платформы из поступившей комиссии"));
});

test("admin commission setup uses the approved estimate and current pool/partner percentages", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const handler = fs.readFileSync(new URL("./backend/functions/api/handler.js", import.meta.url), "utf8");
  assert.ok(admin.includes("Утверждённая смета = сумма основного договора"),
    "admin must identify the single commission base");
  assert.ok(admin.includes("Общий комиссионный пул, 5–8%:"),
    "admin must constrain the total pool to the agreed range");
  assert.ok(admin.includes("Комиссия партнёра, 1–3%:"),
    "admin must constrain the partner share to the agreed range");
  assert.ok(admin.includes("estimateAmount:amount,totalPoolPercent:pool,partnerPercent:partner,companyId"),
    "admin payload must contain only approved estimate, pool, partner share and company");
  assert.ok(!admin.includes("customerAdvanceRequired"),
    "new commission terms must not include a customer advance gate");
  assert.ok(handler.includes("LEGACY_COMMISSION_MILESTONES_DISABLED"),
    "legacy customer-payment milestone API must remain disabled");
});


test("admin login does not expose API origin or redundant success banner", () => {
  const html = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(!html.includes('id="apiNotice"'), "API notice must not be shown on login");
  assert.ok(!html.includes('$("apiNotice")'), "API origin must not be rendered in login UI");
  assert.ok(!html.includes('notice("Вход выполнен. Данные поступают из серверного API."'), "successful login must not show redundant green banner");
  assert.ok(html.includes("Утверждённая смета = сумма основного договора"), "contract amount must be tied to the approved estimate");
  const company = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(company.includes("Дополнительные работы вне утверждённой сметы в комиссионную базу не входят"), "company report must exclude work outside the approved estimate");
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

test("company deal report collects only contact, approved estimate and comment", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes('["contactedAt","Дата и время контакта","datetime-local"]'),
    "company report must retain the contact timestamp");
  assert.ok(html.includes('["contractEstimateAmount","Утверждённая смета = сумма основного договора, ₽","number"]'),
    "company report must collect the approved estimate as the sole contract base");
  assert.ok(html.includes('note.name="note"'),
    "company report must retain the progress/comment field");
  assert.ok(html.includes("Сведения о предоплатах и платежах клиента не требуются."),
    "company report must not collect customer payment facts");
  assert.ok(html.includes('await Promise.all([loadLeads(),loadCompanyReports()]);status("Отчёт по сделке отправлен администратору.")'),
    "after submitting a report the company must see refreshed lead and report history");
  assert.ok(!html.includes('["paymentDate"')&&!html.includes('["paymentAmount"'),
    "customer payment date and amount fields must remain absent");
});


test("partner dashboard reads the current actual-distribution ledger",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes('id="partnerPayoutSummary"'),"partner must see a compact payout summary");
  assert.ok(html.includes('[["Уже выплачено",totalPaid],["Остаток вашей комиссии",totalRemaining]]'),
    "summary must distinguish actual distributions from the remaining entitlement");
  assert.ok(html.includes('api("/partner/commission")'),
    "partner finance must use the dedicated current commission endpoint");
  assert.ok(html.includes("item.paidAmount")&&html.includes("item.remainingAmount"),
    "partner figures must come from actual distributions and remaining entitlement");
  assert.ok(html.includes("Общий пул и доход платформы партнёрам не раскрываются."),
    "platform pool and platform income must remain private");
  assert.ok(!html.includes("installments.filter(i=>i.status==="),
    "the retired installment-based projection must not drive the partner dashboard");
});


test("partner payout explanation reflects the company-to-platform commission flow",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes("Строительная компания перечисляет полный комиссионный пул OBEKTIKA"),
    "partner must understand that the company pays the full pool to OBEKTIKA");
  assert.ok(html.includes("согласованную долю 1–3%"),
    "partner entitlement must be described as the agreed 1–3 percent share");
  assert.ok(html.includes("Клиентские платежи не влияют на расчёт и перечисление вашей комиссии."),
    "customer payments must not gate partner commission");
  assert.ok(html.includes("Общий пул и доход платформы партнёрам не раскрываются."),
    "platform pool and retained income must remain undisclosed");
});

test("company closeout checkboxes and monetary report inputs are mobile accessible", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes('el("label","report-field report-check")'),
    "closeout confirmations must render as compact horizontal checkbox rows");
  assert.ok(html.includes(".report-check input{width:20px;min-width:20px;min-height:20px;"),
    "checkboxes must not expand to full-width text inputs on mobile");
  assert.ok(html.includes('text=el("span","","Работы на объекте завершены")'),
    "work-completion confirmation must have a readable label");
  assert.ok(html.includes('input.required=true'),
    "work-completion checkbox must be required before closing the object");
  assert.ok(html.includes('input.inputMode="decimal"'),
    "approved estimate field must request a decimal keypad on mobile");
  assert.ok(html.includes('wrap.append(input);form.append(wrap);'),
    "report inputs must remain wrapped by accessible labels");
  assert.ok(!html.includes('input.setAttribute("aria-label","Дата оплаты'),
    "retired customer-payment date field must not remain in the company form");
});

test("company object closure depends on completed work, not customer payment", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes("function createClosureForm(lead)"));
  assert.ok(html.includes("Работы на объекте завершены"),
    "company must explicitly confirm that the work is complete");
  assert.ok(html.includes("workCompleted:true"),
    "completion confirmation must be sent to the API");
  assert.ok(html.includes('status:"paid"'),
    "existing completed-object status transition must be preserved");
  assert.ok(html.includes("для закрытия объекта не требуется"),
    "customer payment must not be required for object closure");
  assert.ok(!html.includes("finalPaymentReceived"),
    "customer final-payment confirmation must not gate object closure");
});

test("partner and company contact fields are present and encrypted schema migration exists", () => {
  const partner = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const consent = fs.readFileSync(new URL("./consent.html", import.meta.url), "utf8");
  const migration = fs.readFileSync(new URL("./backend/migrations/20261209_company_phone_client_email.sql", import.meta.url), "utf8");
  assert.ok(consent.includes('id="clientEmail"'));
  assert.ok(consent.includes('clientEmail:$("clientEmail").value.trim()'));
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
      assert.ok(html.includes("Заблокировать доступ")&&html.includes("item.accessBlockedAt"),
        "admin UI must expose exception-only access blocking without mandatory per-file publication");
    }else{
      assert.ok(html.includes("Скачать можно только опубликованные версии"),
        "company UI must gate download controls to published versions");
      assert.ok(html.includes('"/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download'),
        "company UI must request a role-scoped download URL for the exact version");
    }
  });
}

test("admin document registry exposes automatic release and emergency access blocking",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes('data-tab="documents"'));
 assert.ok(html.includes("releaseMode"));
 assert.ok(html.includes('version.releaseMode==="automatic"'));
 assert.ok(html.includes('item.accessBlockedAt'));
 assert.ok(html.includes('toggleAdminDocumentAccess'));
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/access"'));
 assert.ok(html.includes("JSON.stringify({blocked,note})"));
 assert.ok(html.includes("Администратор может заблокировать доступ к отдельному документу"));
 assert.ok(html.includes('id="adminDocumentPager"')&&html.includes('id="prevAdminDocuments"')&&html.includes('id="nextAdminDocuments"'));
 assert.ok(html.includes("docOffset>0&&docOffset>=docTotal"));
 assert.ok(!html.includes("/versions/") || !html.includes("/publish"));
 assert.ok(!html.includes("/versions/") || !html.includes("/review"));
});
test("automatic document release is represented as private role-based access, not public publication",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes("Файлы регистрируются и размещаются автоматически в приватном хранилище"));
 assert.ok(html.includes("Доступ партнёра и строительной компании определяется правами соответствующей сделки"));
 assert.ok(html.includes("Антивирусная проверка не выполнялась"));
 assert.ok(html.includes("это не является подтверждением отсутствия вредоносного содержимого"));
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/access"'));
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


test("public landing finance illustration follows the current company-pool and partner-share model",()=>{
  const html=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  assert.ok(html.includes("РАСЧЁТНАЯ КОМИССИЯ ПАРТНЁРА"));
  assert.ok(html.includes("160 000 ₽"));
  assert.ok(html.includes("Комиссионный пул компании · 8%"));
  assert.ok(html.includes("60 000 ₽"));
  assert.ok(html.includes("Партнёрская доля · 3%"));
  assert.ok(html.includes("100 000 ₽"));
  assert.ok(html.includes("Остаток платформы · 5%"));
  assert.ok(!html.includes("Первый этап · выплата подтверждена"));
  assert.ok(!html.includes("Второй этап · после приёмки объекта"));
  assert.ok(html.includes("Клиентские платежи и дополнительные работы вне утверждённой сметы не являются основанием для расчёта партнёрской комиссии."));
});

test("OBEKTIKA social preview references the published PNG asset consistently",()=>{
  const html=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  const image="https://obektika.ru/assets/og-obektika.png?v=20261210-png";
  assert.ok(html.includes('property="og:image" content="'+image+'"'));
  assert.ok(html.includes('property="og:image:secure_url" content="'+image+'"'));
  assert.ok(html.includes('name="twitter:image" content="'+image+'"'));
  assert.ok(html.includes('property="og:image:type" content="image/png"'));
  assert.ok(html.includes('property="og:image:width" content="600"'));
  assert.ok(html.includes('property="og:image:height" content="315"'));
  assert.ok(!html.includes("og-obektika.svg?v=20261209-logo"));
});

test("partner and company document cabinets explicitly disclose the not-scanned state",()=>{
  for(const file of ["partner.html","company.html","admin.html"]){
    const html=fs.readFileSync(new URL("./"+file,import.meta.url),"utf8");
    assert.ok(html.includes('not_scanned:"Антивирусная проверка не выполнялась"'),
      file+" must not imply an antivirus clean verdict when scanning is disabled");
  }
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  assert.ok(admin.includes("это не является подтверждением отсутствия вредоносного содержимого"),
    "administrator must see the explicit limitation of format/integrity checks");
});


test("OBEKTIKA privacy policy is first-party and linked from public and partner pages",()=>{
  const policy=fs.readFileSync(new URL("./privacy.html",import.meta.url),"utf8");
  const landing=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
  const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  const account=fs.readFileSync(new URL("./account.html",import.meta.url),"utf8");
  assert.ok(policy.includes('rel="canonical" href="https://obektika.ru/privacy.html"'));
  assert.ok(policy.includes("Дашкевич Иосиф Иосифович"));
  assert.ok(policy.includes("668203328452"));
  assert.ok(policy.includes("Российская Федерация, Свердловская область"));
  assert.ok(policy.includes("iosifdashkevich@gmail.com"));
  assert.ok(landing.includes("./privacy.html"));
  assert.ok(partner.includes("./privacy.html"));
  assert.ok(!landing.includes("plaster.su/privacy"));
  assert.ok(!partner.includes("plaster.su/privacy"));
  assert.ok(partner.includes('api("/partner/consent-requests"'));
  assert.ok(handler.includes('CLIENT_CONSENT_FLOW_NOT_CONFIGURED'));
  assert.ok(handler.includes('CONSENT_REGISTRY_NOT_CONFIGURED'));
  assert.ok(company.includes("./privacy.html"));
  assert.ok(admin.includes("./privacy.html"));
  assert.ok(account.includes("./privacy.html"));
});


test("admin and company portals distinguish client-origin consent from historical partner attestation",()=>{
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
  assert.ok(admin.includes('l.consentVersion==="client-processing-v1"?"Версия согласия клиента"'));
  assert.ok(admin.includes('l.consentVersion==="client-processing-v1"?"Согласие клиента подтверждено"'));
  assert.ok(admin.includes("Время фиксации подтверждения партнёра"));
  assert.ok(company.includes('clientOriginConsent?"Версия согласия клиента"'));
  assert.ok(company.includes('clientOriginConsent?"Согласие клиента подтверждено"'));
  assert.ok(company.includes("Подтверждение партнёра зафиксировано"));
  assert.ok(!admin.includes('field("Согласие получено",l.consentAt)'));
  assert.ok(!company.includes('["Согласие получено",lead.consentAt'));
});


test("admin UI and API fail closed until an immutable client-origin consent record exists",()=>{
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 assert.ok(admin.includes("/company-consent-request"));
 assert.ok(admin.includes("передача компании пока не выполнена."));

 assert.ok(!admin.includes("consentEvidenceConfirmed:true"));
 assert.ok(!admin.includes("consentEvidenceReference:evidenceReference.trim()"));
 assert.ok(handler.includes("CONSENT_REGISTRY_NOT_CONFIGURED"));
});


test("partner UI creates a client-origin consent link without collecting client personal data",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 assert.ok(partner.includes('id="createClientConsentLink"'));
 assert.ok(partner.includes('api("/partner/consent-requests"'));
 assert.ok(partner.includes("Партнёр не вводит и не передаёт персональные данные клиента"));
 assert.ok(!partner.includes('id="clientName"'));
 assert.ok(!partner.includes('id="clientPhone"'));
});


test("privacy policy describes the current hosting uncertainty and consent-evidence audit",()=>{
 const policy=fs.readFileSync(new URL("./privacy.html",import.meta.url),"utf8");
 assert.ok(policy.includes("EthioDeploy"));
 assert.ok(policy.includes("физическую страну/регион размещения"));
 assert.ok(policy.includes("фактическая передача данных компании остаётся заблокированной до подключения дополнительной проверки личности"));
 assert.ok(policy.includes("Администратор не может заменить согласие клиента своей отметкой."));
 assert.ok(policy.includes("данные удостоверяющих документов"));
 assert.ok(policy.includes("части 5 статьи 18"));
 assert.ok(policy.includes("отдельное уведомление по статье 12"));
 assert.ok(policy.includes("оно не заменяет уведомление о намерении осуществлять обработку по статье 22"));
 assert.ok(policy.includes("backend и PostgreSQL использовался EthioDeploy"));
});


test("electronic consent templates and server routes are separate by purpose",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const repository=fs.readFileSync(new URL("./backend/functions/api/postgres-repository.js",import.meta.url),"utf8");
 const first=fs.readFileSync(new URL("./client-consent-obektika.html",import.meta.url),"utf8");
 const second=fs.readFileSync(new URL("./client-consent-company.html",import.meta.url),"utf8");
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 assert.ok(partner.includes('api("/partner/consent-requests"'));
 assert.ok(handler.includes('path === "/consent/confirm"'));
 assert.ok(handler.includes('path === "/partner/consent-requests"'));
 assert.ok(repository.includes("consent_text_versions"));
 assert.ok(page.includes("/consent/preview"));
 assert.ok(page.includes("/consent/confirm"));
 assert.ok(first.includes("Оно не разрешает передачу моих контактных данных строительной компании."));
 assert.ok(second.includes("Наименование строительной компании"));
 assert.ok(second.includes("Ссылка на Политику обработки персональных данных компании"));
});


test("client consent inline script parses and the checkbox is not preselected",()=>{
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 const script=page.match(/<script>([\s\S]*?)<\/script>/);
 assert.ok(script,"consent page inline script exists");
 assert.doesNotThrow(()=>new vm.Script(script[1]));
 assert.match(page,/<input id="consent" type="checkbox" required>/);
 assert.doesNotMatch(page,/<input id="consent"[^>]*checked/i);
});

test("client can privately view and revoke consent with a separate one-time credential",()=>{
 const page=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
 const consent=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(page.includes('name="robots" content="noindex,nofollow"'));
 assert.ok(page.includes('location.hash'));
 assert.ok(page.includes('/consent/record'));
 assert.ok(page.includes('/consent/revoke'));
 assert.ok(page.includes('confirm:true'));
 assert.ok(consent.includes('./consent-record.html#r='));
 assert.ok(admin.includes('Согласия и доказательства'));
 assert.ok(admin.includes('/consents'));
});

test("client consent record page inline script parses",()=>{
 const page=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
 const script=page.match(/<script>([\s\S]*?)<\/script>/);
 assert.ok(script,"consent record page inline script exists");
 assert.doesNotThrow(()=>new vm.Script(script[1]));
});

test("client consent page is noindex, displays exact text and requires an explicit unchecked confirmation",()=>{
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 assert.ok(page.includes('name="robots" content="noindex,nofollow"'));
 assert.ok(page.includes('id="consent" type="checkbox" required'));
 assert.ok(page.includes('body:JSON.stringify({token})'));
 assert.ok(page.includes('body:JSON.stringify(body)'));
 assert.ok(page.includes('consent:true'));
 assert.ok(page.includes('credentials:"omit"'));
 assert.ok(page.includes('cache:"no-store"'));
});


test("admin QR library is self-hosted and its MIT license is preserved",()=>{
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 const library=fs.readFileSync(new URL("./assets/qrcodejs-1.0.0.min.js",import.meta.url),"utf8");
 const license=fs.readFileSync(new URL("./assets/qrcodejs.LICENSE.txt",import.meta.url),"utf8");
 assert.ok(admin.includes('./assets/qrcodejs-1.0.0.min.js'));
 assert.ok(!admin.includes("cdnjs.cloudflare.com/ajax/libs/qrcodejs"));
 assert.ok(library.includes("QRCode"));
 assert.ok(license.includes("Copyright (c) 2012 davidshimjs"));
 assert.ok(license.includes("MIT License"));
});


test("partner application requires a separate standalone applicant consent document",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const template=fs.readFileSync(new URL("./partner-application-consent.html",import.meta.url),"utf8");
 assert.ok(partner.includes('const APPLICATION_CONSENT_VERSION="partner-application-consent-v2"'));
 assert.ok(partner.includes("./partner-application-consent.html"));
 assert.ok(partner.includes("Я отдельно подписал согласие заявителя"));
 assert.ok(partner.includes('error.message==="PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"'));
 assert.ok(partner.includes("Заявка не отправлена и не сохранена."));
 assert.ok(handler.includes('const APPLICATION_CONSENT_VERSION = "partner-application-consent-v2"'));
 assert.ok(template.includes("Согласие заявителя на обработку персональных данных"));
 assert.ok(template.includes("отдельно от самой заявки"));
});


test("admin consent registry flags corrupted evidence instead of presenting it as valid text",()=>{
  const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  assert.ok(html.includes("if(record.integrityError){"),"admin must branch on failed consent snapshot integrity");
  assert.ok(html.includes("Текст скрыт и не может использоваться как достоверное доказательство."),"admin must explain that corrupted text is not valid evidence");
  assert.ok(html.includes("Требуется расследование целостности."),"admin must direct operators to investigate integrity failures");
});

test("client consent page preserves revoke access when evidence integrity fails",()=>{
  const html=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
  assert.ok(html.includes("error.data?.record"),"client must retain safe metadata returned with the integrity error");
  assert.ok(html.includes("record.integrityError?"),"client must not display a corrupted snapshot as verified text");
  assert.ok(html.includes("Вы по-прежнему можете отозвать согласие."),"client must be told revocation remains available");
});

test("admin document registry exposes explicit review and publication actions for quarantined files",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes("reviewAdminDocument(item,version,\"approved\""),"quarantined documents need an admin approval action");
 assert.ok(html.includes("reviewAdminDocument(item,version,\"rejected\""),"quarantined documents need an admin rejection action");
 assert.ok(html.includes('"/review"'),"admin review action must call the review endpoint");
 assert.ok(html.includes('"/publish"'),"approved quarantined documents must have a publication action");
 assert.ok(html.includes("До решения администратора файл недоступен партнёру и строительной компании."));
});


test("admin document review requires a server-validated audit note and displays accurate quarantine states",()=>{
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(handler.includes('note.length < 3 || note.length > 2000'),"API must reject missing or too-short review reasons");
 assert.ok(admin.includes("Ожидает ручной проверки"));
 assert.ok(admin.includes("Одобрено, ожидает публикации"));
 assert.ok(admin.includes("Доступ по ролям"));
});
 hides the stale API setup notice when the shared API origin is configured", () => {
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
  assert.ok(admin.includes("function partnerLeadFinance(lead,settlement)"),
    "partner finance card must use the current settlement projection");
  assert.ok(admin.includes("Number(settlement?.estimateAmount||lead.contractAmount||0)>0"),
    "approved estimate must remain visible even before commission terms are configured");
  assert.ok(admin.includes("if(!settlement){"),
    "missing settlement data must render a safe empty state");
  assert.ok(admin.includes("Комиссионные условия ещё не заданы либо новый реестр пока не подключён."),
    "leads without commission terms must show a clear empty state");
});

test("admin commission settlement separates platform entitlement from undistributed cash", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(admin.includes('field("Доля OBEKTIKA по условиям",money(Math.max(0,item.poolDue-item.partnerEntitlement)))'));
  assert.ok(admin.includes('field("Не распределено из поступившей комиссии (включая остаток партнёрской доли)",money(item.platformRetainedFromReceived))'));
  assert.ok(admin.includes('metric("Не распределено из поступившей комиссии",totals.retained)'));
  assert.ok(!admin.includes("Остаток платформы из полученной комиссии"));
  assert.ok(!admin.includes("Остаток платформы из поступившей комиссии"));
});

test("admin commission setup uses the approved estimate and current pool/partner percentages", () => {
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const handler = fs.readFileSync(new URL("./backend/functions/api/handler.js", import.meta.url), "utf8");
  assert.ok(admin.includes("Утверждённая смета = сумма основного договора"),
    "admin must identify the single commission base");
  assert.ok(admin.includes("Общий комиссионный пул, 5–8%:"),
    "admin must constrain the total pool to the agreed range");
  assert.ok(admin.includes("Комиссия партнёра, 1–3%:"),
    "admin must constrain the partner share to the agreed range");
  assert.ok(admin.includes("estimateAmount:amount,totalPoolPercent:pool,partnerPercent:partner,companyId"),
    "admin payload must contain only approved estimate, pool, partner share and company");
  assert.ok(!admin.includes("customerAdvanceRequired"),
    "new commission terms must not include a customer advance gate");
  assert.ok(handler.includes("LEGACY_COMMISSION_MILESTONES_DISABLED"),
    "legacy customer-payment milestone API must remain disabled");
});


test("admin login does not expose API origin or redundant success banner", () => {
  const html = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  assert.ok(!html.includes('id="apiNotice"'), "API notice must not be shown on login");
  assert.ok(!html.includes('$("apiNotice")'), "API origin must not be rendered in login UI");
  assert.ok(!html.includes('notice("Вход выполнен. Данные поступают из серверного API."'), "successful login must not show redundant green banner");
  assert.ok(html.includes("Утверждённая смета = сумма основного договора"), "contract amount must be tied to the approved estimate");
  const company = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(company.includes("Дополнительные работы вне утверждённой сметы в комиссионную базу не входят"), "company report must exclude work outside the approved estimate");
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

test("company deal report collects only contact, approved estimate and comment", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes('["contactedAt","Дата и время контакта","datetime-local"]'),
    "company report must retain the contact timestamp");
  assert.ok(html.includes('["contractEstimateAmount","Утверждённая смета = сумма основного договора, ₽","number"]'),
    "company report must collect the approved estimate as the sole contract base");
  assert.ok(html.includes('note.name="note"'),
    "company report must retain the progress/comment field");
  assert.ok(html.includes("Сведения о предоплатах и платежах клиента не требуются."),
    "company report must not collect customer payment facts");
  assert.ok(html.includes('await Promise.all([loadLeads(),loadCompanyReports()]);status("Отчёт по сделке отправлен администратору.")'),
    "after submitting a report the company must see refreshed lead and report history");
  assert.ok(!html.includes('["paymentDate"')&&!html.includes('["paymentAmount"'),
    "customer payment date and amount fields must remain absent");
});


test("partner dashboard reads the current actual-distribution ledger",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes('id="partnerPayoutSummary"'),"partner must see a compact payout summary");
  assert.ok(html.includes('[["Уже выплачено",totalPaid],["Остаток вашей комиссии",totalRemaining]]'),
    "summary must distinguish actual distributions from the remaining entitlement");
  assert.ok(html.includes('api("/partner/commission")'),
    "partner finance must use the dedicated current commission endpoint");
  assert.ok(html.includes("item.paidAmount")&&html.includes("item.remainingAmount"),
    "partner figures must come from actual distributions and remaining entitlement");
  assert.ok(html.includes("Общий пул и доход платформы партнёрам не раскрываются."),
    "platform pool and platform income must remain private");
  assert.ok(!html.includes("installments.filter(i=>i.status==="),
    "the retired installment-based projection must not drive the partner dashboard");
});


test("partner payout explanation reflects the company-to-platform commission flow",()=>{
  const html=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  assert.ok(html.includes("Строительная компания перечисляет полный комиссионный пул OBEKTIKA"),
    "partner must understand that the company pays the full pool to OBEKTIKA");
  assert.ok(html.includes("согласованную долю 1–3%"),
    "partner entitlement must be described as the agreed 1–3 percent share");
  assert.ok(html.includes("Клиентские платежи не влияют на расчёт и перечисление вашей комиссии."),
    "customer payments must not gate partner commission");
  assert.ok(html.includes("Общий пул и доход платформы партнёрам не раскрываются."),
    "platform pool and retained income must remain undisclosed");
});

test("company closeout checkboxes and monetary report inputs are mobile accessible", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes('el("label","report-field report-check")'),
    "closeout confirmations must render as compact horizontal checkbox rows");
  assert.ok(html.includes(".report-check input{width:20px;min-width:20px;min-height:20px;"),
    "checkboxes must not expand to full-width text inputs on mobile");
  assert.ok(html.includes('text=el("span","","Работы на объекте завершены")'),
    "work-completion confirmation must have a readable label");
  assert.ok(html.includes('input.required=true'),
    "work-completion checkbox must be required before closing the object");
  assert.ok(html.includes('input.inputMode="decimal"'),
    "approved estimate field must request a decimal keypad on mobile");
  assert.ok(html.includes('wrap.append(input);form.append(wrap);'),
    "report inputs must remain wrapped by accessible labels");
  assert.ok(!html.includes('input.setAttribute("aria-label","Дата оплаты'),
    "retired customer-payment date field must not remain in the company form");
});

test("company object closure depends on completed work, not customer payment", () => {
  const html = fs.readFileSync(new URL("./company.html", import.meta.url), "utf8");
  assert.ok(html.includes("function createClosureForm(lead)"));
  assert.ok(html.includes("Работы на объекте завершены"),
    "company must explicitly confirm that the work is complete");
  assert.ok(html.includes("workCompleted:true"),
    "completion confirmation must be sent to the API");
  assert.ok(html.includes('status:"paid"'),
    "existing completed-object status transition must be preserved");
  assert.ok(html.includes("для закрытия объекта не требуется"),
    "customer payment must not be required for object closure");
  assert.ok(!html.includes("finalPaymentReceived"),
    "customer final-payment confirmation must not gate object closure");
});

test("partner and company contact fields are present and encrypted schema migration exists", () => {
  const partner = fs.readFileSync(new URL("./partner.html", import.meta.url), "utf8");
  const admin = fs.readFileSync(new URL("./admin.html", import.meta.url), "utf8");
  const consent = fs.readFileSync(new URL("./consent.html", import.meta.url), "utf8");
  const migration = fs.readFileSync(new URL("./backend/migrations/20261209_company_phone_client_email.sql", import.meta.url), "utf8");
  assert.ok(consent.includes('id="clientEmail"'));
  assert.ok(consent.includes('clientEmail:$("clientEmail").value.trim()'));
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
      assert.ok(html.includes("Заблокировать доступ")&&html.includes("item.accessBlockedAt"),
        "admin UI must expose exception-only access blocking without mandatory per-file publication");
    }else{
      assert.ok(html.includes("Скачать можно только опубликованные версии"),
        "company UI must gate download controls to published versions");
      assert.ok(html.includes('"/documents/"+encodeURIComponent(item.documentId)+"/versions/"+encodeURIComponent(version.versionId)+"/download'),
        "company UI must request a role-scoped download URL for the exact version");
    }
  });
}

test("admin document registry exposes automatic release and emergency access blocking",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes('data-tab="documents"'));
 assert.ok(html.includes("releaseMode"));
 assert.ok(html.includes('version.releaseMode==="automatic"'));
 assert.ok(html.includes('item.accessBlockedAt'));
 assert.ok(html.includes('toggleAdminDocumentAccess'));
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/access"'));
 assert.ok(html.includes("JSON.stringify({blocked,note})"));
 assert.ok(html.includes("Администратор может заблокировать доступ к отдельному документу"));
 assert.ok(html.includes('id="adminDocumentPager"')&&html.includes('id="prevAdminDocuments"')&&html.includes('id="nextAdminDocuments"'));
 assert.ok(html.includes("docOffset>0&&docOffset>=docTotal"));
 assert.ok(!html.includes("/versions/") || !html.includes("/publish"));
 assert.ok(!html.includes("/versions/") || !html.includes("/review"));
});
test("automatic document release is represented as private role-based access, not public publication",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes("Файлы регистрируются и размещаются автоматически в приватном хранилище"));
 assert.ok(html.includes("Доступ партнёра и строительной компании определяется правами соответствующей сделки"));
 assert.ok(html.includes("Антивирусная проверка не выполнялась"));
 assert.ok(html.includes("это не является подтверждением отсутствия вредоносного содержимого"));
 assert.ok(html.includes('"/admin/documents/"+encodeURIComponent(item.documentId)+"/access"'));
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


test("public landing finance illustration follows the current company-pool and partner-share model",()=>{
  const html=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  assert.ok(html.includes("РАСЧЁТНАЯ КОМИССИЯ ПАРТНЁРА"));
  assert.ok(html.includes("160 000 ₽"));
  assert.ok(html.includes("Комиссионный пул компании · 8%"));
  assert.ok(html.includes("60 000 ₽"));
  assert.ok(html.includes("Партнёрская доля · 3%"));
  assert.ok(html.includes("100 000 ₽"));
  assert.ok(html.includes("Остаток платформы · 5%"));
  assert.ok(!html.includes("Первый этап · выплата подтверждена"));
  assert.ok(!html.includes("Второй этап · после приёмки объекта"));
  assert.ok(html.includes("Клиентские платежи и дополнительные работы вне утверждённой сметы не являются основанием для расчёта партнёрской комиссии."));
});

test("OBEKTIKA social preview references the published PNG asset consistently",()=>{
  const html=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  const image="https://obektika.ru/assets/og-obektika.png?v=20261210-png";
  assert.ok(html.includes('property="og:image" content="'+image+'"'));
  assert.ok(html.includes('property="og:image:secure_url" content="'+image+'"'));
  assert.ok(html.includes('name="twitter:image" content="'+image+'"'));
  assert.ok(html.includes('property="og:image:type" content="image/png"'));
  assert.ok(html.includes('property="og:image:width" content="600"'));
  assert.ok(html.includes('property="og:image:height" content="315"'));
  assert.ok(!html.includes("og-obektika.svg?v=20261209-logo"));
});

test("partner and company document cabinets explicitly disclose the not-scanned state",()=>{
  for(const file of ["partner.html","company.html","admin.html"]){
    const html=fs.readFileSync(new URL("./"+file,import.meta.url),"utf8");
    assert.ok(html.includes('not_scanned:"Антивирусная проверка не выполнялась"'),
      file+" must not imply an antivirus clean verdict when scanning is disabled");
  }
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  assert.ok(admin.includes("это не является подтверждением отсутствия вредоносного содержимого"),
    "administrator must see the explicit limitation of format/integrity checks");
});


test("OBEKTIKA privacy policy is first-party and linked from public and partner pages",()=>{
  const policy=fs.readFileSync(new URL("./privacy.html",import.meta.url),"utf8");
  const landing=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
  const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
  const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
  const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  const account=fs.readFileSync(new URL("./account.html",import.meta.url),"utf8");
  assert.ok(policy.includes('rel="canonical" href="https://obektika.ru/privacy.html"'));
  assert.ok(policy.includes("Дашкевич Иосиф Иосифович"));
  assert.ok(policy.includes("668203328452"));
  assert.ok(policy.includes("Российская Федерация, Свердловская область"));
  assert.ok(policy.includes("iosifdashkevich@gmail.com"));
  assert.ok(landing.includes("./privacy.html"));
  assert.ok(partner.includes("./privacy.html"));
  assert.ok(!landing.includes("plaster.su/privacy"));
  assert.ok(!partner.includes("plaster.su/privacy"));
  assert.ok(partner.includes('api("/partner/consent-requests"'));
  assert.ok(handler.includes('CLIENT_CONSENT_FLOW_NOT_CONFIGURED'));
  assert.ok(handler.includes('CONSENT_REGISTRY_NOT_CONFIGURED'));
  assert.ok(company.includes("./privacy.html"));
  assert.ok(admin.includes("./privacy.html"));
  assert.ok(account.includes("./privacy.html"));
});


test("admin and company portals distinguish client-origin consent from historical partner attestation",()=>{
  const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  const company=fs.readFileSync(new URL("./company.html",import.meta.url),"utf8");
  assert.ok(admin.includes('l.consentVersion==="client-processing-v1"?"Версия согласия клиента"'));
  assert.ok(admin.includes('l.consentVersion==="client-processing-v1"?"Согласие клиента подтверждено"'));
  assert.ok(admin.includes("Время фиксации подтверждения партнёра"));
  assert.ok(company.includes('clientOriginConsent?"Версия согласия клиента"'));
  assert.ok(company.includes('clientOriginConsent?"Согласие клиента подтверждено"'));
  assert.ok(company.includes("Подтверждение партнёра зафиксировано"));
  assert.ok(!admin.includes('field("Согласие получено",l.consentAt)'));
  assert.ok(!company.includes('["Согласие получено",lead.consentAt'));
});


test("admin UI and API fail closed until an immutable client-origin consent record exists",()=>{
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 assert.ok(admin.includes("/company-consent-request"));
 assert.ok(admin.includes("передача компании пока не выполнена."));

 assert.ok(!admin.includes("consentEvidenceConfirmed:true"));
 assert.ok(!admin.includes("consentEvidenceReference:evidenceReference.trim()"));
 assert.ok(handler.includes("CONSENT_REGISTRY_NOT_CONFIGURED"));
});


test("partner UI creates a client-origin consent link without collecting client personal data",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 assert.ok(partner.includes('id="createClientConsentLink"'));
 assert.ok(partner.includes('api("/partner/consent-requests"'));
 assert.ok(partner.includes("Партнёр не вводит и не передаёт персональные данные клиента"));
 assert.ok(!partner.includes('id="clientName"'));
 assert.ok(!partner.includes('id="clientPhone"'));
});


test("privacy policy describes the current hosting uncertainty and consent-evidence audit",()=>{
 const policy=fs.readFileSync(new URL("./privacy.html",import.meta.url),"utf8");
 assert.ok(policy.includes("EthioDeploy"));
 assert.ok(policy.includes("физическую страну/регион размещения"));
 assert.ok(policy.includes("фактическая передача данных компании остаётся заблокированной до подключения дополнительной проверки личности"));
 assert.ok(policy.includes("Администратор не может заменить согласие клиента своей отметкой."));
 assert.ok(policy.includes("данные удостоверяющих документов"));
 assert.ok(policy.includes("части 5 статьи 18"));
 assert.ok(policy.includes("отдельное уведомление по статье 12"));
 assert.ok(policy.includes("оно не заменяет уведомление о намерении осуществлять обработку по статье 22"));
 assert.ok(policy.includes("backend и PostgreSQL использовался EthioDeploy"));
});


test("electronic consent templates and server routes are separate by purpose",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const repository=fs.readFileSync(new URL("./backend/functions/api/postgres-repository.js",import.meta.url),"utf8");
 const first=fs.readFileSync(new URL("./client-consent-obektika.html",import.meta.url),"utf8");
 const second=fs.readFileSync(new URL("./client-consent-company.html",import.meta.url),"utf8");
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 assert.ok(partner.includes('api("/partner/consent-requests"'));
 assert.ok(handler.includes('path === "/consent/confirm"'));
 assert.ok(handler.includes('path === "/partner/consent-requests"'));
 assert.ok(repository.includes("consent_text_versions"));
 assert.ok(page.includes("/consent/preview"));
 assert.ok(page.includes("/consent/confirm"));
 assert.ok(first.includes("Оно не разрешает передачу моих контактных данных строительной компании."));
 assert.ok(second.includes("Наименование строительной компании"));
 assert.ok(second.includes("Ссылка на Политику обработки персональных данных компании"));
});


test("client consent inline script parses and the checkbox is not preselected",()=>{
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 const script=page.match(/<script>([\s\S]*?)<\/script>/);
 assert.ok(script,"consent page inline script exists");
 assert.doesNotThrow(()=>new vm.Script(script[1]));
 assert.match(page,/<input id="consent" type="checkbox" required>/);
 assert.doesNotMatch(page,/<input id="consent"[^>]*checked/i);
});

test("client can privately view and revoke consent with a separate one-time credential",()=>{
 const page=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
 const consent=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(page.includes('name="robots" content="noindex,nofollow"'));
 assert.ok(page.includes('location.hash'));
 assert.ok(page.includes('/consent/record'));
 assert.ok(page.includes('/consent/revoke'));
 assert.ok(page.includes('confirm:true'));
 assert.ok(consent.includes('./consent-record.html#r='));
 assert.ok(admin.includes('Согласия и доказательства'));
 assert.ok(admin.includes('/consents'));
});

test("client consent record page inline script parses",()=>{
 const page=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
 const script=page.match(/<script>([\s\S]*?)<\/script>/);
 assert.ok(script,"consent record page inline script exists");
 assert.doesNotThrow(()=>new vm.Script(script[1]));
});

test("client consent page is noindex, displays exact text and requires an explicit unchecked confirmation",()=>{
 const page=fs.readFileSync(new URL("./consent.html",import.meta.url),"utf8");
 assert.ok(page.includes('name="robots" content="noindex,nofollow"'));
 assert.ok(page.includes('id="consent" type="checkbox" required'));
 assert.ok(page.includes('body:JSON.stringify({token})'));
 assert.ok(page.includes('body:JSON.stringify(body)'));
 assert.ok(page.includes('consent:true'));
 assert.ok(page.includes('credentials:"omit"'));
 assert.ok(page.includes('cache:"no-store"'));
});


test("admin QR library is self-hosted and its MIT license is preserved",()=>{
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 const library=fs.readFileSync(new URL("./assets/qrcodejs-1.0.0.min.js",import.meta.url),"utf8");
 const license=fs.readFileSync(new URL("./assets/qrcodejs.LICENSE.txt",import.meta.url),"utf8");
 assert.ok(admin.includes('./assets/qrcodejs-1.0.0.min.js'));
 assert.ok(!admin.includes("cdnjs.cloudflare.com/ajax/libs/qrcodejs"));
 assert.ok(library.includes("QRCode"));
 assert.ok(license.includes("Copyright (c) 2012 davidshimjs"));
 assert.ok(license.includes("MIT License"));
});


test("partner application requires a separate standalone applicant consent document",()=>{
 const partner=fs.readFileSync(new URL("./partner.html",import.meta.url),"utf8");
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const template=fs.readFileSync(new URL("./partner-application-consent.html",import.meta.url),"utf8");
 assert.ok(partner.includes('const APPLICATION_CONSENT_VERSION="partner-application-consent-v2"'));
 assert.ok(partner.includes("./partner-application-consent.html"));
 assert.ok(partner.includes("Я отдельно подписал согласие заявителя"));
 assert.ok(partner.includes('error.message==="PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"'));
 assert.ok(partner.includes("Заявка не отправлена и не сохранена."));
 assert.ok(handler.includes('const APPLICATION_CONSENT_VERSION = "partner-application-consent-v2"'));
 assert.ok(template.includes("Согласие заявителя на обработку персональных данных"));
 assert.ok(template.includes("отдельно от самой заявки"));
});


test("admin consent registry flags corrupted evidence instead of presenting it as valid text",()=>{
  const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
  assert.ok(html.includes("if(record.integrityError){"),"admin must branch on failed consent snapshot integrity");
  assert.ok(html.includes("Текст скрыт и не может использоваться как достоверное доказательство."),"admin must explain that corrupted text is not valid evidence");
  assert.ok(html.includes("Требуется расследование целостности."),"admin must direct operators to investigate integrity failures");
});

test("client consent page preserves revoke access when evidence integrity fails",()=>{
  const html=fs.readFileSync(new URL("./consent-record.html",import.meta.url),"utf8");
  assert.ok(html.includes("error.data?.record"),"client must retain safe metadata returned with the integrity error");
  assert.ok(html.includes("record.integrityError?"),"client must not display a corrupted snapshot as verified text");
  assert.ok(html.includes("Вы по-прежнему можете отозвать согласие."),"client must be told revocation remains available");
});

test("admin document registry exposes explicit review and publication actions for quarantined files",()=>{
 const html=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(html.includes("reviewAdminDocument(item,version,\"approved\""),"quarantined documents need an admin approval action");
 assert.ok(html.includes("reviewAdminDocument(item,version,\"rejected\""),"quarantined documents need an admin rejection action");
 assert.ok(html.includes('"/review"'),"admin review action must call the review endpoint");
 assert.ok(html.includes('"/publish"'),"approved quarantined documents must have a publication action");
 assert.ok(html.includes("До решения администратора файл недоступен партнёру и строительной компании."));
});


test("admin document review requires a server-validated audit note and displays accurate quarantine states",()=>{
 const handler=fs.readFileSync(new URL("./backend/functions/api/handler.js",import.meta.url),"utf8");
 const admin=fs.readFileSync(new URL("./admin.html",import.meta.url),"utf8");
 assert.ok(handler.includes('note.length < 3 || note.length > 2000'),"API must reject missing or too-short review reasons");
 assert.ok(admin.includes("Ожидает ручной проверки"));
 assert.ok(admin.includes("Одобрено, ожидает публикации"));
 assert.ok(admin.includes("Доступ по ролям"));
});
