const channels = {
  general: "Community chat and announcements",
  announcements: "Important community updates",
  random: "Anything and everything",
  memes: "Share your favorite memes",
  Lobby: "Join the voice conversation"
};
const authScreen = document.querySelector("#authScreen");
const authForm = document.querySelector("#authForm");
const authError = document.querySelector("#authError");
const authToggle = document.querySelector("#authToggle");
const authTitle = document.querySelector("#authTitle");
const authDescription = document.querySelector("#authDescription");
const authSubmit = document.querySelector("#authSubmit");
const authPassword = document.querySelector("#authPassword");
const keyDialog = document.querySelector("#keyDialog");
const keyForm = document.querySelector("#keyForm");
const keyInput = document.querySelector("#serverPassphrase");
const keyError = document.querySelector("#keyError");
const channelButtons = [...document.querySelectorAll(".channel")];
const channelTitle = document.querySelector("#channelTitle");
const channelInput = document.querySelector("#messageInput");
const topic = document.querySelector(".header-topic");
const messageList = document.querySelector("#messageList");
const composer = document.querySelector("#composer");
const membersTitle = document.querySelector("#membersTitle");
const membersList = document.querySelector("#membersList");
const voicePanel = document.querySelector("#voicePanel");
const voiceStatus = document.querySelector("#voiceStatus");
const enableAudioButton = document.querySelector("#enableAudioButton");
const directMessages = document.querySelector("#directMessages");

let registerMode = false;
let currentUser = null;
let messageKey = null;
let socket = null;
let socketReady = false;
let selfId = null;
let currentChannel = "general";
let currentRecipient = null;
let localStream = null;
let iceServers = [{ urls: "stun:stun.l.google.com:19302" }];
let isMuted = false;
let isDeafened = false;
const peerConnections = new Map();
const messageIds = new Set();
const pendingIce = new Map();

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers
    }
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed.");
  return data;
}

function showAuthError(message) {
  authError.textContent = message;
}

function setAuthMode(register) {
  registerMode = register;
  authTitle.textContent = register ? "Create an account" : "Welcome back!";
  authDescription.textContent = register
    ? "Join your SecureCord community."
    : "We're so excited to see you again!";
  authSubmit.textContent = register ? "Create Account" : "Log In";
  authToggle.textContent = register
    ? "Already have an account? Log in"
    : "Need an account? Register";
  authPassword.autocomplete = register ? "new-password" : "current-password";
  authPassword.minLength = register ? 12 : 1;
  showAuthError("");
}

function showKeyDialog() {
  keyInput.value = "";
  keyError.textContent = "";
  if (!keyDialog.open) keyDialog.showModal();
  keyInput.focus();
}

function initials(name) {
  return name.slice(0, 2).toUpperCase();
}

function renderPresence(users) {
  membersTitle.textContent = `ONLINE — ${users.length}`;
  membersList.replaceChildren();
  for (const username of users) {
    const button = document.createElement("button");
    button.className = "member";
    button.type = "button";
    if (username !== currentUser) {
      button.title = `Message ${username}`;
      button.addEventListener("click", () => openDirectMessage(username));
    }
    const avatar = document.createElement("div");
    avatar.className = "avatar self";
    avatar.textContent = initials(username);
    const dot = document.createElement("span");
    dot.className = "status-dot";
    avatar.append(dot);
    const details = document.createElement("span");
    const name = document.createElement("strong");
    name.textContent = username;
    const status = document.createElement("small");
    status.textContent = username === currentUser ? "You · Online" : "Click to message";
    details.append(name, status);
    button.append(avatar, details);
    membersList.append(button);
  }
}

function addDirectMessageButton(username) {
  const existing = [...directMessages.querySelectorAll("button")].find((button) => button.dataset.username === username);
  if (existing) return existing;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "channel direct-message";
  button.dataset.username = username;
  const avatar = document.createElement("span");
  avatar.className = "dm-avatar";
  avatar.textContent = initials(username);
  const name = document.createElement("span");
  name.textContent = username;
  button.append(avatar, name);
  button.addEventListener("click", () => openDirectMessage(username));
  directMessages.append(button);
  return button;
}

function conversationIdFor(username) {
  return `dm:${[currentUser.toLowerCase(), username.toLowerCase()].sort().join(":")}`;
}

async function loadDirectMessageList() {
  const peers = await api("/api/direct-messages");
  directMessages.replaceChildren();
  for (const username of peers) addDirectMessageButton(username);
}

async function openDirectMessage(username) {
  if (username === currentUser) return;
  currentRecipient = username;
  currentChannel = conversationIdFor(username);
  channelButtons.forEach((button) => button.classList.remove("active"));
  directMessages.querySelectorAll("button").forEach((button) => {
    button.classList.toggle("active", button.dataset.username === username);
  });
  addDirectMessageButton(username).classList.add("active");
  channelTitle.textContent = username;
  topic.textContent = "Direct message";
  channelInput.placeholder = `Message ${username}`;
  document.querySelector(".header-channel .hash").textContent = "@";
  try {
    await loadMessages(
      `/api/direct-messages?with=${encodeURIComponent(username)}`,
      currentChannel,
      `Direct message with ${username}`,
      `This is the beginning of your conversation with ${username}.`
    );
  } catch (error) {
    setVoiceStatus(`Could not load direct messages: ${error.message}`);
  }
}

function createMessageElement({ username, createdAt, text }) {
  const message = document.createElement("div");
  message.className = "message";
  const avatar = document.createElement("div");
  avatar.className = "avatar self";
  avatar.textContent = initials(username);
  const body = document.createElement("div");
  body.className = "message-body";
  const header = document.createElement("div");
  header.className = "message-head";
  const author = document.createElement("strong");
  author.textContent = username;
  const time = document.createElement("time");
  time.textContent = new Date(createdAt).toLocaleString([], {
    dateStyle: "medium",
    timeStyle: "short"
  });
  const paragraph = document.createElement("p");
  paragraph.textContent = text;
  header.append(author, time);
  body.append(header, paragraph);
  message.append(avatar, body);
  return message;
}

function encodeBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function decodeBase64(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function encryptText(text, channel) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(channel) },
    messageKey,
    new TextEncoder().encode(text)
  );
  return { iv: encodeBase64(iv), cipherText: encodeBase64(new Uint8Array(cipher)) };
}

async function decryptText(payload) {
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: decodeBase64(payload.iv),
      additionalData: new TextEncoder().encode(payload.channel)
    },
    messageKey,
    decodeBase64(payload.cipherText)
  );
  return new TextDecoder().decode(plain);
}

async function displayEncryptedMessage(payload) {
  if (messageIds.has(payload.id) || payload.channel !== currentChannel) return;
  messageIds.add(payload.id);
  let text;
  try {
    text = await decryptText(payload);
  } catch {
    text = "[Could not decrypt — check the shared server passphrase]";
  }
  messageList.append(createMessageElement({
    username: payload.username,
    createdAt: payload.createdAt,
    text
  }));
  messageList.scrollTop = messageList.scrollHeight;
}

async function loadMessages(url, conversationId, title, description) {
  currentChannel = conversationId;
  messageIds.clear();
  messageList.querySelectorAll(".message").forEach((message) => message.remove());
  document.querySelector(".channel-intro h1").textContent = title;
  document.querySelector(".channel-intro p").textContent = description;
  const history = await api(url);
  for (const message of history) await displayEncryptedMessage(message);
}

async function loadChannel(channel) {
  currentRecipient = null;
  document.querySelector(".header-channel .hash").textContent = "#";
  await loadMessages(
    `/api/messages?channel=${encodeURIComponent(channel)}`,
    channel,
    `Welcome to #${channel}!`,
    `This is the start of the #${channel} channel.`
  );
}

function setVoiceStatus(message) {
  voiceStatus.textContent = message;
}

function sendSocket(data) {
  if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(data));
}

function connectSocket() {
  socketReady = false;
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  socket = new WebSocket(`${protocol}//${location.host}/ws`);
  socket.addEventListener("message", async ({ data }) => {
    let event;
    try {
      event = JSON.parse(data);
    } catch {
      return;
    }
    if (event.type === "ready") {
      selfId = event.id;
      socketReady = true;
    } else if (event.type === "presence") {
      renderPresence(event.users);
    } else if (event.type === "message") {
      await displayEncryptedMessage(event.message);
    } else if (event.type === "call-peers") {
      for (const peer of event.peers) {
        if (selfId < peer.id) createOffer(peer);
      }
    } else if (event.type === "call-peer-joined") {
      if (selfId && selfId < event.peer.id && localStream) createOffer(event.peer);
    } else if (event.type === "signal") {
      await handleSignal(event);
    } else if (event.type === "call-peer-left") {
      closePeer(event.peerId);
    }
  });
  socket.addEventListener("close", () => {
    socketReady = false;
    if (localStream) leaveCall();
  });
  socket.addEventListener("error", () => {
    setVoiceStatus("Live connection failed. Refresh and sign in again.");
  });
}

async function startChat(username) {
  currentUser = username;
  document.querySelector(".user-meta strong").textContent = username;
  authScreen.hidden = true;
  showKeyDialog();
}

async function unlockChat(passphrase) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  messageKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode("SecureCord shared server key v1"),
      iterations: 310000,
      hash: "SHA-256"
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  const serverConfig = await api("/api/ice-servers");
  iceServers = serverConfig.iceServers;
  keyDialog.close();
  connectSocket();
  try {
    await loadDirectMessageList();
    await loadChannel(currentChannel);
  } catch (error) {
    setVoiceStatus(error.message);
  }
}

authToggle.addEventListener("click", () => setAuthMode(!registerMode));

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  authSubmit.disabled = true;
  showAuthError("");
  try {
    const username = document.querySelector("#authUsername").value.trim();
    const password = authPassword.value;
    const result = await api(registerMode ? "/api/register" : "/api/login", {
      method: "POST",
      body: JSON.stringify({ username, password })
    });
    authPassword.value = "";
    await startChat(result.username);
  } catch (error) {
    showAuthError(error.message);
  } finally {
    authSubmit.disabled = false;
  }
});

keyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  keyError.textContent = "";
  try {
    if (new TextEncoder().encode(keyInput.value).length < 8) {
      throw new Error("Use a passphrase with at least 8 characters.");
    }
    await unlockChat(keyInput.value);
    keyInput.value = "";
  } catch (error) {
    keyError.textContent = error.message;
  }
});

keyDialog.addEventListener("cancel", (event) => event.preventDefault());
document.querySelector("#keyButton").addEventListener("click", () => {
  messageKey = null;
  if (socket) socket.close();
  showKeyDialog();
});

channelButtons.forEach((button) => {
  button.addEventListener("click", async () => {
    channelButtons.forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    currentRecipient = null;
    currentChannel = button.dataset.channel;
    directMessages.querySelectorAll("button").forEach((item) => item.classList.remove("active"));
    channelTitle.textContent = currentChannel;
    topic.textContent = channels[currentChannel] || "";
    channelInput.placeholder = `Message #${currentChannel}`;
    document.querySelector(".header-channel .hash").textContent = "#";
    if (messageKey) {
      try {
        await loadChannel(currentChannel);
      } catch (error) {
        setVoiceStatus(error.message);
      }
    }
  });
});

composer.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = channelInput.value.trim();
  if (!text || !messageKey) return;
  channelInput.disabled = true;
  try {
    const encrypted = await encryptText(text, currentChannel);
    await api(currentRecipient ? "/api/direct-messages" : "/api/messages", {
      method: "POST",
      body: JSON.stringify(currentRecipient
        ? { recipient: currentRecipient, ...encrypted }
        : { channel: currentChannel, ...encrypted })
    });
    channelInput.value = "";
    setVoiceStatus("");
  } catch (error) {
    setVoiceStatus(`Could not send message: ${error.message}`);
  } finally {
    channelInput.disabled = false;
    channelInput.focus();
  }
});

function sendSignal(peerId, data) {
  sendSocket({ type: "signal", to: peerId, data });
}

function createPeer(peer) {
  if (peerConnections.has(peer.id)) return peerConnections.get(peer.id);
  const connection = new RTCPeerConnection({
    iceServers
  });
  for (const track of localStream.getTracks()) connection.addTrack(track, localStream);
  connection.addEventListener("icecandidate", ({ candidate }) => {
    if (candidate) sendSignal(peer.id, { type: "ice-candidate", candidate });
  });
  connection.addEventListener("track", ({ streams }) => {
    let audio = document.querySelector(`#remote-audio-${CSS.escape(peer.id)}`);
    if (!audio) {
      audio = document.createElement("audio");
      audio.id = `remote-audio-${peer.id}`;
      audio.autoplay = true;
      audio.playsInline = true;
      voicePanel.append(audio);
    }
    audio.srcObject = streams[0];
    audio.muted = isDeafened;
    audio.play().catch(() => {
      setVoiceStatus("Your browser blocked incoming audio. Select Enable audio to hear the call.");
      enableAudioButton.hidden = false;
    });
  });
  connection.addEventListener("connectionstatechange", () => {
    if (connection.connectionState === "failed") {
      setVoiceStatus("Call connection failed. Check your network or configure a TURN relay.");
    }
  });
  peerConnections.set(peer.id, connection);
  return connection;
}

async function createOffer(peer) {
  try {
    const connection = createPeer(peer);
    const offer = await connection.createOffer();
    await connection.setLocalDescription(offer);
    sendSignal(peer.id, { type: "offer", description: connection.localDescription });
  } catch (error) {
    setVoiceStatus(`Could not start call: ${error.message}`);
  }
}

async function handleSignal(event) {
  try {
    const peer = { id: event.from, username: event.username };
    const connection = createPeer(peer);
    if (event.data.type === "offer") {
      await connection.setRemoteDescription(event.data.description);
      const candidates = pendingIce.get(peer.id) || [];
      pendingIce.delete(peer.id);
      for (const candidate of candidates) await connection.addIceCandidate(candidate);
      const answer = await connection.createAnswer();
      await connection.setLocalDescription(answer);
      sendSignal(peer.id, { type: "answer", description: connection.localDescription });
    } else if (event.data.type === "answer" && !connection.currentRemoteDescription) {
      await connection.setRemoteDescription(event.data.description);
      const candidates = pendingIce.get(peer.id) || [];
      pendingIce.delete(peer.id);
      for (const candidate of candidates) await connection.addIceCandidate(candidate);
    } else if (event.data.type === "ice-candidate") {
      if (connection.remoteDescription) {
        await connection.addIceCandidate(event.data.candidate);
      } else {
        const candidates = pendingIce.get(peer.id) || [];
        candidates.push(event.data.candidate);
        pendingIce.set(peer.id, candidates);
      }
    }
  } catch (error) {
    setVoiceStatus(`Call signaling error: ${error.message}`);
  }
}

async function joinCall() {
  if (localStream) return leaveCall();
  if (!socketReady) {
    setVoiceStatus("Connecting… please try again in a moment.");
    return;
  }
  try {
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true });
    localStream.getAudioTracks().forEach((track) => { track.enabled = !isMuted; });
    setVoiceStatus("Connected to voice. Your microphone is on.");
    document.querySelector("#callButton").textContent = "☎";
    document.querySelector("#callButton").title = "Leave voice call";
    document.querySelector("#muteButton").disabled = false;
    document.querySelector("#deafenButton").disabled = false;
    sendSocket({ type: "call-join" });
  } catch (error) {
    setVoiceStatus(error.name === "NotAllowedError"
      ? "Microphone permission is required to join voice."
      : `Could not start voice call: ${error.message}`);
  }
}

function closePeer(peerId) {
  peerConnections.get(peerId)?.close();
  peerConnections.delete(peerId);
  pendingIce.delete(peerId);
  document.querySelector(`#remote-audio-${CSS.escape(peerId)}`)?.remove();
}

function leaveCall() {
  sendSocket({ type: "call-leave" });
  for (const peerId of peerConnections.keys()) closePeer(peerId);
  localStream?.getTracks().forEach((track) => track.stop());
  localStream = null;
  setVoiceStatus("");
  enableAudioButton.hidden = true;
  document.querySelector("#callButton").textContent = "☎";
  document.querySelector("#callButton").title = "Join voice call";
  document.querySelector("#muteButton").disabled = true;
  document.querySelector("#deafenButton").disabled = true;
}

document.querySelector("#callButton").addEventListener("click", joinCall);
document.querySelector("#muteButton").addEventListener("click", (event) => {
  isMuted = !isMuted;
  localStream?.getAudioTracks().forEach((track) => { track.enabled = !isMuted; });
  event.currentTarget.setAttribute("aria-label", isMuted ? "Unmute microphone" : "Mute microphone");
  event.currentTarget.title = isMuted ? "Unmute microphone" : "Mute microphone";
});
document.querySelector("#deafenButton").addEventListener("click", (event) => {
  isDeafened = !isDeafened;
  document.querySelectorAll(".voice-panel audio").forEach((audio) => { audio.muted = isDeafened; });
  event.currentTarget.setAttribute("aria-label", isDeafened ? "Enable incoming audio" : "Deafen");
  event.currentTarget.title = isDeafened ? "Enable incoming audio" : "Deafen";
});
enableAudioButton.addEventListener("click", async () => {
  isDeafened = false;
  document.querySelectorAll(".voice-panel audio").forEach((audio) => { audio.muted = false; });
  try {
    await Promise.all([...document.querySelectorAll(".voice-panel audio")].map((audio) => audio.play()));
    enableAudioButton.hidden = true;
    setVoiceStatus("Incoming call audio is enabled.");
  } catch (error) {
    setVoiceStatus(`Could not enable incoming audio: ${error.message}`);
  }
});
document.querySelector("#logoutButton").addEventListener("click", async () => {
  leaveCall();
  try {
    await api("/api/logout", { method: "POST", body: "{}" });
    socket?.close();
    currentUser = null;
    messageKey = null;
    authScreen.hidden = false;
    setAuthMode(false);
  } catch (error) {
    setVoiceStatus(`Could not log out: ${error.message}`);
  }
});

api("/api/me")
  .then(({ username }) => {
    if (username) startChat(username);
    else authScreen.hidden = false;
  })
  .catch((error) => {
    authScreen.hidden = false;
    showAuthError(`Could not connect to SecureCord: ${error.message}`);
  });
