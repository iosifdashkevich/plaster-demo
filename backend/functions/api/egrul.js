const API_URL = "https://api-fns.ru/api/egr";
const MAX_RESPONSE_BYTES = 1_000_000;

export function normalizeInn(value) {
  return String(value ?? "").replace(/\D/g, "");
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

function text(value) {
  if (typeof value === "string" || typeof value === "number") return String(value).trim();
  return "";
}

function findEntity(item) {
  if (!item || typeof item !== "object") return null;
  return item["ЮЛ"] || item["ИП"] || item["ЮЛ/ИП"] || item;
}

export function normalizeEgrulResponse(payload, requestedInn, checkedAt = new Date().toISOString()) {
  const items = Array.isArray(payload?.items) ? payload.items : [];
  const inn = normalizeInn(requestedInn);
  const entity = items.map(findEntity).find(x => normalizeInn(x?.ИНН || x?.ИННФЛ || x?.inn) === inn);
  if (!entity) return null;
  const fullName = text(entity.НаимПолнЮЛ || entity.НаимПолн || entity.Наименование || entity.ФИОПолн);
  const shortName = text(entity.НаимСокрЮЛ || entity.НаимСокр || fullName);
  const status = text(entity.Статус || entity.Состояние);
  const registryStatus = status || "Не указан в ответе реестра";
  const ogrn = text(entity.ОГРН || entity.ОГРНИП);
  const kpp = text(entity.КПП);
  const legalAddress = text(entity.АдресПолн || entity.Адрес || entity.СвАдрес?.АдресПолн || entity.СвАдрес?.АдресРФ?.АдресПолн);
  const registrationDate = text(entity.ДатаРег || entity.ДатаОГРН);
  const okved = text(entity.ОКВЭД || entity.КодОКВЭД || entity.СвОКВЭД?.КодОКВЭД);
  if (!fullName && !shortName) return null;
  return {
    inn, ogrn: ogrn || null, kpp: kpp || null,
    fullName: fullName || shortName, shortName: shortName || fullName,
    legalAddress: legalAddress || null, registryStatus,
    registrationDate: /^\d{4}-\d{2}-\d{2}$/.test(registrationDate) ? registrationDate : null,
    okved: okved || null,
    registrySource: "API-ФНС · данные ЕГРЮЛ",
    registryCheckedAt: checkedAt
  };
}

export async function lookupEgrulByInn(innValue, { apiKey = process.env.EGRUL_API_KEY || "", fetchImpl = globalThis.fetch, now = () => new Date() } = {}) {
  const inn = normalizeInn(innValue);
  if (!isValidInn(inn)) {
    const error = new Error("INVALID_INN");
    error.statusCode = 400;
    throw error;
  }
  if (!apiKey || typeof fetchImpl !== "function") {
    const error = new Error("EGRUL_PROVIDER_NOT_CONFIGURED");
    error.statusCode = 503;
    throw error;
  }
  const url = new URL(API_URL);
  url.searchParams.set("req", inn);
  url.searchParams.set("key", apiKey);
  let response;
  try {
    response = await fetchImpl(url, { method: "GET", headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) });
  } catch {
    const error = new Error("EGRUL_PROVIDER_UNAVAILABLE");
    error.statusCode = 502;
    throw error;
  }
  if (!response.ok) {
    const error = new Error("EGRUL_PROVIDER_ERROR");
    error.statusCode = 502;
    throw error;
  }
  const declaredSize = Number(response.headers?.get?.("content-length") || 0);
  if (declaredSize > MAX_RESPONSE_BYTES) {
    const error = new Error("EGRUL_RESPONSE_TOO_LARGE");
    error.statusCode = 502;
    throw error;
  }
  let payload;
  try {
    const raw = await response.text();
    if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) throw new Error("TOO_LARGE");
    payload = JSON.parse(raw);
  } catch {
    const error = new Error("EGRUL_INVALID_RESPONSE");
    error.statusCode = 502;
    throw error;
  }
  if (payload?.error || payload?.error_code) {
    const error = new Error("EGRUL_PROVIDER_ERROR");
    error.statusCode = 502;
    throw error;
  }
  const result = normalizeEgrulResponse(payload, inn, now().toISOString());
  if (!result) {
    const error = new Error("EGRUL_COMPANY_NOT_FOUND");
    error.statusCode = 404;
    throw error;
  }
  return result;
}
