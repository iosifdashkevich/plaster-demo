import { createServer } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { handler as apiHandler } from "./runtime.js";

const MAX_BODY_BYTES = 16_384;

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  });
  res.end(JSON.stringify(payload));
}

/**
 * Adapts the existing API Gateway-style handler to a regular Node HTTP server.
 * Compatible with Render web services; no local or in-memory data fallback.
 */
export function createHttpServer(handler = apiHandler) {
  return createServer(async (req, res) => {
    try {
      const chunks = [];
      let bodyBytes = 0;

      for await (const chunk of req) {
        bodyBytes += chunk.length;
        if (bodyBytes > MAX_BODY_BYTES) {
          // Keep the response connection alive; drain the request instead of
          // destroying the socket before the 413 response reaches the client.
          sendJson(res, 413, { error: "BODY_TOO_LARGE" });
          req.resume();
          return;
        }
        chunks.push(chunk);
      }

      const url = new URL(req.url || "/", "http://localhost");
      const headers = Object.fromEntries(
        Object.entries(req.headers).map(([key, value]) => [
          key.toLowerCase(),
          Array.isArray(value) ? value.join(", ") : String(value ?? "")
        ])
      );

      const queryStringParameters = Object.fromEntries(url.searchParams.entries());
      const event = {
        httpMethod: req.method || "GET",
        path: url.pathname,
        headers,
        queryStringParameters,
        body: chunks.length ? Buffer.concat(chunks).toString("utf8") : "",
        isBase64Encoded: false,
        requestContext: {
          identity: { sourceIp: req.socket.remoteAddress || "unknown" },
          http: {
            method: req.method || "GET",
            path: url.pathname,
            sourceIp: req.socket.remoteAddress || "unknown"
          }
        }
      };

      const result = await handler(event);
      const statusCode = Number.isInteger(result?.statusCode) ? result.statusCode : 500;
      const responseHeaders = result?.headers && typeof result.headers === "object"
        ? result.headers
        : { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };

      res.writeHead(statusCode, responseHeaders);
      res.end(typeof result?.body === "string" ? result.body : "");
    } catch (error) {
      if (!res.headersSent) sendJson(res, 500, { error: "INTERNAL_SERVER_ERROR" });
      else res.destroy();
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const port = Number.parseInt(process.env.PORT || "10000", 10);
  const server = createHttpServer();
  server.listen(port, "0.0.0.0", () => {
    // Render detects the bound port; avoid logging environment or secret values.
    process.stdout.write("PLASTER PARTNERS API listening on port " + port + "\n");
  });
}
