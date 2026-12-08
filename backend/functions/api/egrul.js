const API_URL = "https://api.checko.ru/v2/company";
const MAX_RESPONSE_BYTES = 1_000_000;

export function normalizeInn(value) {
  return String(value ?? "").replace(/\\D/g, "");
}

export function isValidInn(value) {
  const inn = normalizeInn(value);
  if (inn.length === 10) {
    const weights = [2,4,10,3,5,9,4,6,8];
    const checksum = weights.reduce((sum, weight, i) => sum + weight * Number(inn[i]), 0) % 11 % 10;
    return checksum === Number(inn[9]);
  }
  if (inn.length === 12) {
    const firstWeights = [7,2,4,10,3,5,9,4,6,8,0];
    const secondWeights = [3,7,2,4,10,3,5,9,4,6,8];
    const first = firstWeights.reduce((sum, weight, i) => sum + weight * Number(inn[i]), 0) % 11 % 10;
    const second = secondWeights.reduce((sum, weight, i) => sum + weight * Number(inn[i]), 0) % 11 % 10;
    return first === Number(inn[10]) && second === Number(inn[11]);
  }
  return false;
}

const text = value => typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
const nested = (obj, ...keys) => keys.reduce((value, key) => value?.[key], obj);

export function normalizeEgrulResponse(payload, requestedInn, checkedAt = new Date().toISOString()) {
  const data = payload?.data || payload?.company || payload;
  const inn = normalizeInn(requestedInn);
  if (normalizeInn(data?.ИНН || data?.inn) !== inn) return null;
  const fullName = text(data.НаимПолн || data.НаимПолнЮЛ || data.full_name);
  const shortName = text(data.НаимСокр || data.НаимСокрЮЛ || data.short_name || fullName);
  const status = text(nested(data, "Статус", "Наим") || data.Статус || data.status);
  const leader = Array.isArray(data.Руковод) ? data.Руковод[0] : data.Руководитель || data.director || null;
  const representativeName = text(leader?.ФИО || leader?.ФИОПолн || leader?.name);
  const representativePosition = text(leader?.НаимДолжн || leader?.ВидДолжн || leader?.position);
  const address = text(nested(data, "ЮрАдрес", "АдресРФ") || nested(data, "ЮрАдрес", "Адрес") || data.АдресПолн || data.legal_address);
  const registrationDate = text(data.ДатаРег || data.ДатаОГРН || data.registration_date);
  const okved = text(nested(data, "ОКВЭД", "Код") || data.КодОКВЭД || data.okved);
  if (!fullName && !shortName) return null;
  return {
    inn, ogrn: text(data.ОГРН || data.ogrn) || null, kpp: text(data.КПП || data.kpp) || null,
    fullName: fullName || shortName, shortName: shortName || fullName,
    legalAddress: address || null, registryStatus: status || "Не указан в ответе реестра",
    registrationDate: /^\\d{4}-\\d{2}-\\d{2}$/.test(registrationDate) ? registrationDate : null,
    okved: okved || null, representativeName: representativeName || null,
    representativePosition: representativePosition || null,
    registrySource: "Checko API · данные ЕГРЮЛ", registryCheckedAt: checkedAt
  };
}

export async function lookupEgrulByInn(innValue, { apiKey = process.env.CHECKO_API_KEY || "", fetchImpl = globalThis.fetch, now = () => new Date() } = {}) {
  const inn = normalizeInn(innValue);
  if (!isValidInn(inn)) { const error = new Error("INVALID_INN"); error.statusCode = 400; throw error; }
  if (!apiKey || typeof fetchImpl !== "function") { const error = new Error("EGRUL_PROVIDER_NOT_CONFIGURED"); error.statusCode = 503; throw error; }
  const url = new URL(API_URL);
  url.searchParams.set("inn", inn);
  url.searchParams.set("key", apiKey);
  let response;
  try { response = await fetchImpl(url, { method: "GET", headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) }); }
  catch { const error = new Error("EGRUL_PROVIDER_UNAVAILABLE"); error.statusCode = 502; throw error; }
  if (!response.ok) { const error = new Error("EGRUL_PROVIDER_ERROR"); error.statusCode = 502; throw error; }
  if (Number(response.headers?.get?.("content-length") || 0) > MAX_RESPONSE_BYTES) { const error = new Error("EGRUL_RESPONSE_TOO_LARGE"); error.statusCode = 502; throw error; }
  let payload;
  try { const raw = await response.text(); if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) throw new Error("TOO_LARGE"); payload = JSON.parse(raw); }
  catch { const error = new Error("EGRUL_INVALID_RESPONSE"); error.statusCode = 502; throw error; }
  if (payload?.meta?.status === "error" || payload?.error || payload?.error_code) { const error = new Error("EGRUL_PROVIDER_ERROR"); error.statusCode = 502; throw error; }
  const result = normalizeEgrulResponse(payload, inn, now().toISOString());
  if (!result) { const error = new Error("EGRUL_COMPANY_NOT_FOUND"); error.statusCode = 404; throw error; }
  return result;
}
