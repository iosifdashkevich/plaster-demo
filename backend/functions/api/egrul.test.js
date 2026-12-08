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

const checkoPayload = { meta: { status: "ok" }, data: {
  ИНН: "7707083893", ОГРН: "1027700132195", КПП: "770701001",
  НаимПолн: "ПОЛНОЕ НАЗВАНИЕ", НаимСокр: "ООО НАЗВАНИЕ",
  Статус: { Наим: "Действующее" }, ЮрАдрес: { АдресРФ: "Москва" },
  ДатаРег: "1991-12-03", ОКВЭД: { Код: "64.19" },
  Руковод: [{ ФИО: "Иванов Иван Иванович", НаимДолжн: "Генеральный директор" }]
}};

test("normalizes Checko company response to a safe profile DTO", () => {
  const dto = normalizeEgrulResponse(checkoPayload, "7707083893", "2026-12-08T00:00:00.000Z");
  assert.equal(dto.inn, "7707083893");
  assert.equal(dto.shortName, "ООО НАЗВАНИЕ");
  assert.equal(dto.legalAddress, "Москва");
  assert.equal(dto.representativeName, "Иванов Иван Иванович");
  assert.equal(dto.representativePosition, "Генеральный директор");
  assert.equal(dto.registrySource, "Checko API · данные ЕГРЮЛ");
  assert.equal(dto.registryCheckedAt, "2026-12-08T00:00:00.000Z");
  assert.equal(normalizeEgrulResponse({data:{}}, "7707083893"), null);
});

test("lookup requires valid INN and configured Checko key", async () => {
  await assert.rejects(() => lookupEgrulByInn("123"), /INVALID_INN/);
  await assert.rejects(() => lookupEgrulByInn("7707083893", {apiKey:""}), /EGRUL_PROVIDER_NOT_CONFIGURED/);
});

test("lookup requests Checko company by INN and parses response", async () => {
  let requested;
  const fetchImpl = async url => {
    requested = new URL(url);
    return {ok:true,headers:{get:()=>null},text:async()=>JSON.stringify(checkoPayload)};
  };
  const result = await lookupEgrulByInn("7707083893",{apiKey:"test-key",fetchImpl,now:()=>new Date("2026-12-08T00:00:00.000Z")});
  assert.equal(requested.origin,"https://api.checko.ru");
  assert.equal(requested.pathname,"/v2/company");
  assert.equal(requested.searchParams.get("inn"),"7707083893");
  assert.equal(requested.searchParams.get("key"),"test-key");
  assert.equal(result.shortName,"ООО НАЗВАНИЕ");
});
