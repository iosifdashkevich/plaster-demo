/**
 * PLASTER PARTNERS — shared API endpoint.
 *
 * Set this to the deployed HTTPS API origin only after the backend is
 * deployed and verified. Do not include a path, credentials or secrets.
 *
 * Keep empty until the backend is deployed. An empty or invalid value
 * deliberately leaves all cabinets disconnected from live submissions.
 */
window.PLASTER_API_BASE = "";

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
