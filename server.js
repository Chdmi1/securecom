const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");
const { randomBytes, scrypt: scryptCallback, timingSafeEqual, createHmac } = require("node:crypto");
const { WebSocketServer, WebSocket } = require("ws");

const scrypt = promisify(scryptCallback);
const port = Number(process.env.PORT || 3000);
const root = __dirname;
const users = new Map();
const sessions = new Map();
const messages = [];
const sockets = new Map();
const callMembers = new Set();
const channels = new Set(["general", "announcements", "random", "memes", "Lobby"]);
const turnUrls = (process.env.TURN_URLS || "").split(",").map((url) => url.trim()).filter(Boolean);
const turnSharedSecret = process.env.TURN_SHARED_SECRET || "";

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

function securityHeaders(response) {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  response.setHeader("Permissions-Policy", "camera=(), microphone=(self), geolocation=()");
  response.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; media-src 'self' blob:; base-uri 'self'; frame-ancestors 'none'"
  );
}

function sendJson(response, status, value) {
  response.statusCode = status;
  response.setHeader("Content-Type", "application/json; charset=utf-8");
  response.setHeader("Cache-Control", "no-store");
  response.end(JSON.stringify(value));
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
    request.on("error", reject);
  });
}

function getSession(request) {
  const cookie = request.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)securecord_session=([a-f0-9]+)/);
  return match ? sessions.get(match[1]) : undefined;
}

function secureCookie(request) {
  return request.headers["x-forwarded-proto"] === "https" || request.socket.encrypted
    ? "; Secure"
    : "";
}

function setSessionCookie(response, request, token) {
  response.setHeader(
    "Set-Cookie",
    `securecord_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${secureCookie(request)}`
  );
}

function clearSessionCookie(response, request) {
  response.setHeader(
    "Set-Cookie",
    `securecord_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie(request)}`
  );
}

function broadcast(data, except) {
  const encoded = JSON.stringify(data);
  for (const [id, socket] of sockets) {
    if (socket !== except && socket.readyState === WebSocket.OPEN) socket.send(encoded);
  }
}

function onlineUsers() {
  return [...new Map([...sockets.values()].map((socket) => [socket.user.username.toLowerCase(), socket.user.username])).values()];
}

function broadcastPresence() {
  broadcast({ type: "presence", users: onlineUsers() });
}

function directConversationId(first, second) {
  return `dm:${[first.toLowerCase(), second.toLowerCase()].sort().join(":")}`;
}

function leaveCall(socket) {
  if (!callMembers.delete(socket.id)) return;
  for (const memberId of callMembers) {
    const member = sockets.get(memberId);
    if (member?.readyState === WebSocket.OPEN) {
      member.send(JSON.stringify({ type: "call-peer-left", peerId: socket.id }));
    }
  }
}

const server = http.createServer(async (request, response) => {
  securityHeaders(response);
  let url;
  try {
    url = new URL(request.url, `http://${request.headers.host}`);
  } catch {
    sendJson(response, 400, { error: "Invalid request URL" });
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/health") {
    sendJson(response, 200, { status: "ok", encryptedMessages: true });
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/me") {
    const session = getSession(request);
    if (!session || session.expiresAt < Date.now()) {
      sendJson(response, 200, { username: null });
      return;
    }
    sendJson(response, 200, { username: session.username });
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/register") {
    try {
      const { username, password } = await readJson(request);
      if (typeof username !== "string" || !/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
        sendJson(response, 400, { error: "Username must be 3–24 letters, numbers, or underscores." });
        return;
      }
      if (typeof password !== "string" || password.length < 12 || password.length > 256) {
        sendJson(response, 400, { error: "Password must be at least 12 characters." });
        return;
      }
      const normalized = username.toLowerCase();
      if (users.has(normalized)) {
        sendJson(response, 409, { error: "That username is already taken." });
        return;
      }
      const salt = randomBytes(16);
      const passwordHash = await scrypt(password, salt, 64);
      const user = { username, salt: salt.toString("hex"), passwordHash: passwordHash.toString("hex") };
      users.set(normalized, user);
      const token = randomBytes(32).toString("hex");
      sessions.set(token, { username: user.username, expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000 });
      setSessionCookie(response, request, token);
      sendJson(response, 201, { username: user.username });
    } catch (error) {
      sendJson(response, 400, { error: error.message || "Could not create account." });
    }
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/login") {
    try {
      const { username, password } = await readJson(request);
      const user = typeof username === "string" ? users.get(username.toLowerCase()) : undefined;
      if (!user || typeof password !== "string") {
        sendJson(response, 401, { error: "Incorrect username or password." });
        return;
      }
      const candidate = await scrypt(password, Buffer.from(user.salt, "hex"), 64);
      if (!timingSafeEqual(candidate, Buffer.from(user.passwordHash, "hex"))) {
        sendJson(response, 401, { error: "Incorrect username or password." });
        return;
      }
      const token = randomBytes(32).toString("hex");
      sessions.set(token, { username: user.username, expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000 });
      setSessionCookie(response, request, token);
      sendJson(response, 200, { username: user.username });
    } catch (error) {
      sendJson(response, 400, { error: error.message || "Could not sign in." });
    }
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/logout") {
    const cookie = request.headers.cookie || "";
    const match = cookie.match(/(?:^|;\s*)securecord_session=([a-f0-9]+)/);
    if (match) sessions.delete(match[1]);
    clearSessionCookie(response, request);
    sendJson(response, 200, { ok: true });
    return;
  }

  if (request.method === "GET" && url.pathname === "/favicon.ico") {
    response.statusCode = 204;
    response.end();
    return;
  }

  if (url.pathname.startsWith("/api/")) {
    const session = getSession(request);
    if (!session || session.expiresAt < Date.now()) {
      sendJson(response, 401, { error: "Sign in to continue." });
      return;
    }

    if (request.method === "GET" && url.pathname === "/api/messages") {
      const channel = url.searchParams.get("channel");
      if (!channels.has(channel)) {
        sendJson(response, 400, { error: "Unknown channel." });
        return;
      }
      sendJson(response, 200, messages.filter((message) => message.channel === channel).slice(-100));
      return;
    }

    if (request.method === "GET" && url.pathname === "/api/ice-servers") {
      if (turnUrls.length && !turnSharedSecret) {
        sendJson(response, 500, { error: "TURN_URLS requires TURN_SHARED_SECRET." });
        return;
      }
      const iceServers = [{ urls: "stun:stun.l.google.com:19302" }];
      if (turnUrls.length) {
        const expiresAt = Math.floor(Date.now() / 1000) + 3600;
        const username = `${expiresAt}:${session.username}`;
        const credential = createHmac("sha1", turnSharedSecret).update(username).digest("base64");
        iceServers.push({ urls: turnUrls, username, credential });
      }
      sendJson(response, 200, { iceServers });
      return;
    }

    if (url.pathname === "/api/direct-messages" && request.method === "GET") {
      const recipient = url.searchParams.get("with");
      if (recipient === null) {
        const peers = new Map();
        for (const message of messages) {
          if (!message.recipient || !message.channel.startsWith("dm:")) continue;
          if (message.username.toLowerCase() === session.username.toLowerCase()) {
            peers.set(message.recipient.toLowerCase(), message.recipient);
          } else if (message.recipient.toLowerCase() === session.username.toLowerCase()) {
            peers.set(message.username.toLowerCase(), message.username);
          }
        }
        sendJson(response, 200, [...peers.values()].sort((a, b) => a.localeCompare(b)));
        return;
      }
      const user = users.get(recipient.toLowerCase());
      if (!user || user.username.toLowerCase() === session.username.toLowerCase()) {
        sendJson(response, 400, { error: "Choose another registered user." });
        return;
      }
      const channel = directConversationId(session.username, user.username);
      sendJson(response, 200, messages.filter((message) => message.channel === channel).slice(-100));
      return;
    }

    if (request.method === "POST" && url.pathname === "/api/messages") {
      try {
        const payload = await readJson(request);
        const iv = typeof payload.iv === "string" ? Buffer.from(payload.iv, "base64") : Buffer.alloc(0);
        const ciphertext = typeof payload.cipherText === "string" ? Buffer.from(payload.cipherText, "base64") : Buffer.alloc(0);
        if (
          !channels.has(payload.channel) ||
          iv.length !== 12 ||
          ciphertext.length < 16 ||
          ciphertext.length > 16 * 1024 ||
          typeof payload.iv !== "string" ||
          typeof payload.cipherText !== "string"
        ) {
          sendJson(response, 400, { error: "Invalid encrypted message." });
          return;
        }
        const message = {
          id: randomBytes(12).toString("hex"),
          channel: payload.channel,
          iv: payload.iv,
          cipherText: payload.cipherText,
          username: session.username,
          createdAt: new Date().toISOString()
        };
        messages.push(message);
        if (messages.length > 2000) messages.shift();
        broadcast({ type: "message", message });
        sendJson(response, 201, { ok: true });
      } catch (error) {
        sendJson(response, 400, { error: error.message || "Could not send message." });
      }
      return;
    }

    if (url.pathname === "/api/direct-messages" && request.method === "POST") {
      try {
        const payload = await readJson(request);
        const recipient = typeof payload.recipient === "string" ? users.get(payload.recipient.toLowerCase()) : undefined;
        const iv = typeof payload.iv === "string" ? Buffer.from(payload.iv, "base64") : Buffer.alloc(0);
        const ciphertext = typeof payload.cipherText === "string" ? Buffer.from(payload.cipherText, "base64") : Buffer.alloc(0);
        if (
          !recipient ||
          recipient.username.toLowerCase() === session.username.toLowerCase() ||
          iv.length !== 12 ||
          ciphertext.length < 16 ||
          ciphertext.length > 16 * 1024 ||
          typeof payload.iv !== "string" ||
          typeof payload.cipherText !== "string"
        ) {
          sendJson(response, 400, { error: "Invalid encrypted direct message." });
          return;
        }
        const message = {
          id: randomBytes(12).toString("hex"),
          channel: directConversationId(session.username, recipient.username),
          recipient: recipient.username,
          iv: payload.iv,
          cipherText: payload.cipherText,
          username: session.username,
          createdAt: new Date().toISOString()
        };
        messages.push(message);
        if (messages.length > 2000) messages.shift();
        const encoded = JSON.stringify({ type: "message", message });
        for (const socket of sockets.values()) {
          if (
            socket.readyState === WebSocket.OPEN &&
            [session.username.toLowerCase(), recipient.username.toLowerCase()].includes(socket.user.username.toLowerCase())
          ) {
            socket.send(encoded);
          }
        }
        sendJson(response, 201, { ok: true });
      } catch (error) {
        sendJson(response, 400, { error: error.message || "Could not send direct message." });
      }
      return;
    }

    sendJson(response, 404, { error: "Not found." });
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
  } catch {
    response.statusCode = 400;
    response.end("Invalid path");
    return;
  }
  const filePath = path.resolve(root, `.${pathname}`);
  if (!filePath.startsWith(`${root}${path.sep}`)) {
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
    response.setHeader("Cache-Control", "no-cache");
    response.end(data);
  });
});

const webSocketServer = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

server.on("upgrade", (request, socket, head) => {
  let origin;
  try {
    origin = new URL(request.headers.origin);
  } catch {
    socket.destroy();
    return;
  }
  if (origin.host !== request.headers.host || new URL(request.url, origin).pathname !== "/ws") {
    socket.destroy();
    return;
  }
  const session = getSession(request);
  if (!session || session.expiresAt < Date.now()) {
    socket.destroy();
    return;
  }
  webSocketServer.handleUpgrade(request, socket, head, (webSocket) => {
    webSocketServer.emit("connection", webSocket, request, session);
  });
});

webSocketServer.on("connection", (socket, _request, session) => {
  socket.id = randomBytes(12).toString("hex");
  socket.user = { username: session.username };
  sockets.set(socket.id, socket);
  socket.send(JSON.stringify({ type: "ready", id: socket.id, username: socket.user.username }));
  broadcastPresence();

  socket.on("message", (raw) => {
    let event;
    try {
      event = JSON.parse(raw.toString());
    } catch {
      socket.close(1008, "Invalid message");
      return;
    }
    if (event.type === "call-join") {
      const peers = [...callMembers]
        .map((id) => sockets.get(id))
        .filter((peer) => peer && peer.readyState === WebSocket.OPEN)
        .map((peer) => ({ id: peer.id, username: peer.user.username }));
      callMembers.add(socket.id);
      socket.send(JSON.stringify({ type: "call-peers", peers }));
      broadcast({ type: "call-peer-joined", peer: { id: socket.id, username: socket.user.username } }, socket);
    } else if (event.type === "call-leave") {
      leaveCall(socket);
    } else if (event.type === "signal" && callMembers.has(socket.id) && typeof event.to === "string") {
      const target = sockets.get(event.to);
      if (
        target &&
        callMembers.has(target.id) &&
        target.readyState === WebSocket.OPEN &&
        event.data &&
        ["offer", "answer", "ice-candidate"].includes(event.data.type)
      ) {
        target.send(JSON.stringify({
          type: "signal",
          from: socket.id,
          username: socket.user.username,
          data: event.data
        }));
      }
    }
  });

  socket.on("close", () => {
    leaveCall(socket);
    sockets.delete(socket.id);
    broadcastPresence();
  });
  socket.on("error", (error) => console.error("WebSocket error:", error.message));
});

server.listen(port, "0.0.0.0", () => {
  console.log(`SecureCord listening on port ${port}`);
});
