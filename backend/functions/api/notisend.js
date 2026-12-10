const API_URL = "https://api.notisend.ru/v1/email/messages";
const PAYMENT_MODES = new Set(["subscriber_priority", "credit_priority", "subscriber", "credit"]);
const EMAIL_RE = /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/;

function requiredString(value, name, maxLength) {
  if (typeof value !== "string" || !value.trim() || value.length > maxLength) {
    throw new Error("NOTISEND_" + name.toUpperCase() + "_INVALID");
  }
  return value.trim();
}

/**
 * Backend-only NotiSend Email API adapter.
 * Never pass credentials to browser code or log request bodies/recipient addresses.
 * A payment mode is mandatory to prevent silently inheriting the provider's default.
 */
export function createNotiSendMailer({
  apiToken,
  fromEmail,
  fromName = "OBEKTIKA",
  payment,
  fetchImpl = globalThis.fetch
} = {}) {
  const token = requiredString(apiToken, "api_token", 4096);
  const sender = requiredString(fromEmail, "from_email", 254).toLowerCase();
  const senderName = requiredString(fromName, "from_name", 120);
  const paymentMode = requiredString(payment, "payment_mode", 40);
  if (!EMAIL_RE.test(sender)) throw new Error("NOTISEND_FROM_EMAIL_INVALID");
  if (!PAYMENT_MODES.has(paymentMode)) throw new Error("NOTISEND_PAYMENT_MODE_INVALID");
  if (typeof fetchImpl !== "function") throw new Error("NOTISEND_FETCH_UNAVAILABLE");

  return Object.freeze({
    async send({ to, subject, text, html } = {}) {
      const recipient = requiredString(to, "recipient", 254).toLowerCase();
      const mailSubject = requiredString(subject, "subject", 200);
      if (!EMAIL_RE.test(recipient)) throw new Error("NOTISEND_RECIPIENT_INVALID");
      if (!(typeof text === "string" && text.length > 0) &&
          !(typeof html === "string" && html.length > 0)) {
        throw new Error("NOTISEND_MESSAGE_BODY_REQUIRED");
      }
      const payload = {
        from_email: sender,
        from_name: senderName,
        to: recipient,
        subject: mailSubject,
        payment: paymentMode,
        ...(typeof text === "string" && text.length ? { text } : {}),
        ...(typeof html === "string" && html.length ? { html } : {})
      };

      let response;
      try {
        response = await fetchImpl(API_URL, {
          method: "POST",
          headers: {
            authorization: "Bearer " + token,
            "content-type": "application/json",
            accept: "application/json"
          },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(10000)
        });
      } catch {
        // Do not automatically retry: a network timeout can occur after the provider
        // accepted the message, and a retry could deliver a duplicate security email.
        throw new Error("NOTISEND_NETWORK_ERROR");
      }

      let result = {};
      try { result = await response.json(); } catch {}
      if (!response.ok) {
        const error = new Error("NOTISEND_REQUEST_FAILED");
        error.status = response.status;
        error.providerCode = typeof result?.error === "string" ? result.error.slice(0, 80) : null;
        throw error;
      }
      if (!result || (typeof result.id !== "number" && typeof result.id !== "string")) {
        throw new Error("NOTISEND_INVALID_RESPONSE");
      }
      return { messageId: String(result.id), status: String(result.status || "queued") };
    }
  });
}

export { API_URL as NOTISEND_MESSAGES_URL, PAYMENT_MODES as NOTISEND_PAYMENT_MODES };
