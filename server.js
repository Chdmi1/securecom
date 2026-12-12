const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const port = Number(process.env.PORT || 3000);
const root = __dirname;
const messages = [];

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon"
};

function securityHeaders(headers) {
  headers.setHeader("X-Content-Type-Options", "nosniff");
  headers.setHeader("X-Frame-Options", "DENY");
  headers.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'");
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (body.length > 64 * 1024) {
        reject(new Error("Request too large"));
        request.destroy();
      }
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
  });
}

const server = http.createServer(async (request, response) => {
  securityHeaders(response);
  const url = new URL(request.url, `http://${request.headers.host}`);

  if (request.method === "GET" && url.pathname === "/api/health") {
    response.setHeader("Content-Type", "application/json");
    response.end(JSON.stringify({ status: "ok", encrypted: true }));
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/messages") {
    try {
      const payload = await readJson(request);
      if (
        typeof payload.channel !== "string" ||
        typeof payload.iv !== "string" ||
        typeof payload.cipherText !== "string"
      ) {
        response.statusCode = 400;
        response.setHeader("Content-Type", "application/json");
        response.end(JSON.stringify({ error: "Encrypted message payload required" }));
        return;
      }

      const stored = {
        channel: payload.channel.slice(0, 64),
        iv: payload.iv,
        cipherText: payload.cipherText,
        createdAt: new Date().toISOString()
      };
      messages.push(stored);
      if (messages.length > 500) messages.shift();
      response.statusCode = 201;
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify({ ok: true }));
    } catch (error) {
      response.statusCode = 400;
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify({ error: error.message }));
    }
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/messages") {
    response.setHeader("Content-Type", "application/json");
    response.end(JSON.stringify(messages));
    return;
  }

  let pathname = url.pathname === "/" ? "/index.html" : url.pathname;
  pathname = path.normalize(pathname).replace(/^(\.\.(\/|\\|$))+/, "");
  const filePath = path.join(root, pathname);
  if (!filePath.startsWith(root)) {
    response.statusCode = 403;
    response.end("Forbidden");
    return;
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      response.statusCode = 404;
      response.setHeader("Content-Type", "text/plain; charset=utf-8");
      response.end("Not found");
      return;
    }
    response.setHeader("Content-Type", types[path.extname(filePath)] || "application/octet-stream");
    response.end(data);
  });
});

server.listen(port, "0.0.0.0", () => {
  console.log(`SecureCord listening on port ${port}`);
});
