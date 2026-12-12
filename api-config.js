/**
 * OBEKTIKA — shared API endpoint.
 *
 * This is a configured endpoint only; deployment and health must be verified
 * independently before production use. Keep this as the HTTPS origin only;
 * never include credentials or secrets.
 */
window.PLASTER_API_BASE = "https://plaster-demo.ethiodeploy.app";

/* Normalize and fail closed before any cabinet page executes. */
(function configurePlasterApi(root) {
  const raw = typeof root.PLASTER_API_BASE === "string"
    ? root.PLASTER_API_BASE.trim()
    : "";
  root.PLASTER_API_CONFIG_ERROR = "";

  if (!raw) {
    root.PLASTER_API_BASE = "";
    return;
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    root.PLASTER_API_BASE = "";
    root.PLASTER_API_CONFIG_ERROR = "INVALID_API_URL";
    return;
  }

  const localHttp = parsed.protocol === "http:"
    && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);

  if ((parsed.protocol !== "https:" && !localHttp)
      || parsed.username || parsed.password
      || parsed.pathname !== "/" || parsed.search || parsed.hash) {
    root.PLASTER_API_BASE = "";
    root.PLASTER_API_CONFIG_ERROR = "API_ORIGIN_REQUIRED";
    return;
  }

  root.PLASTER_API_BASE = parsed.origin;
})(window);
