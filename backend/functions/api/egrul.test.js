import test from "node:test";
import assert from "node:assert/strict";
import { isValidInn, normalizeEgrulResponse, lookupEgrulByInn } from "./egrul.js";

test("validates Russian legal entity and individual entrepreneur INN checksums", () => {
  assert.equal(isValidInn("6671122330"), false);
  assert.equal(isValidInn("7707083893"), true);
  assert.equal(isValidInn("500100732259"), true);
  assert.equal(isValidInn("123"), false);
  assert.equal(isValidInn("77070838930"), false);
});

test("normalizes EGRUL response to a safe company DTO", () => {
  const dto = normalizeEgrulResponse({ items: [{ ЮЛ: {
    ИНН: "7707083893", ОГРН: "1027700132195", КПП: "770701001",
    НаимПолнЮЛ: "ПОЛНОЕ НАЗВАНИЕ", НаимСокрЮЛ: "ООО НАЗВАНИЕ",
    АдресПолн: "Москва", Статус: "Действующее", ДатаРег: "1991-12-03", ОКВЭД: "64.19"
  }}]}, "7707083893", "2026-12-08T00:00:00.000Z");
  assert.equal(dto.inn, "7707083893");
  assert.equal(dto.shortName, "ООО НАЗВАНИЕ");
  assert.equal(dto.legalAddress, "Москва");
  assert.equal(dto.registryCheckedAt, "2026-12-08T00:00:00.000Z");
  assert.equal(normalizeEgrulResponse({items:[]}, "7707083893"), null);
});

test("lookup requires valid INN and configured provider key", async () => {
  await assert.rejects(() => lookupEgrulByInn("123"), /INVALID_INN/);
  await assert.rejects(() => lookupEgrulByInn("7707083893", {apiKey:""}), /EGRUL_PROVIDER_NOT_CONFIGURED/);
});

test("lookup requests the configured registry record and handles provider response", async () => {
  let requested;
  const fetchImpl = async url => {
    requested = new URL(url);
    return {ok:true,headers:{get:()=>null},text:async()=>JSON.stringify({items:[{"ЮЛ":{
      ИНН:"7707083893",ОГРН:"1027700132195",НаимПолнЮЛ:"Полное",НаимСокрЮЛ:"Краткое",Статус:"Действующее"
    }}]})};
  };
  const result = await lookupEgrulByInn("7707083893",{apiKey:"test-key",fetchImpl,now:()=>new Date("2026-12-08T00:00:00.000Z")});
  assert.equal(requested.pathname,"/api/egr");
  assert.equal(requested.searchParams.get("req"),"7707083893");
  assert.equal(requested.searchParams.get("key"),"test-key");
  assert.equal(result.shortName,"Краткое");
});
