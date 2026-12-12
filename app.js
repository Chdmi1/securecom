const channels = {
  general: "Community chat and announcements",
  announcements: "Important community updates",
  random: "Anything and everything",
  memes: "Share your favorite memes",
  Lobby: "Join the voice conversation"
};

const channelButtons = [...document.querySelectorAll(".channel")];
const channelTitle = document.querySelector("#channelTitle");
const channelInput = document.querySelector("#messageInput");
const topic = document.querySelector(".header-topic");
const messageList = document.querySelector("#messageList");
const composer = document.querySelector("#composer");
let messageKeyPromise = getSessionKey();

async function getSessionKey() {
  const saved = sessionStorage.getItem("securecord-aes-key");
  if (saved) {
    const raw = Uint8Array.from(atob(saved), (char) => char.charCodeAt(0));
    return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  }

  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const raw = await crypto.subtle.exportKey("raw", key);
  sessionStorage.setItem(
    "securecord-aes-key",
    btoa(String.fromCharCode(...new Uint8Array(raw)))
  );
  return key;
}

async function encryptText(text) {
  const key = await messageKeyPromise;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(text);
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  return {
    iv: btoa(String.fromCharCode(...iv)),
    cipherText: btoa(String.fromCharCode(...new Uint8Array(cipher)))
  };
}

async function decryptText(payload) {
  try {
    const key = await messageKeyPromise;
    const iv = Uint8Array.from(atob(payload.iv), (char) => char.charCodeAt(0));
    const cipherText = Uint8Array.from(atob(payload.cipherText), (char) => char.charCodeAt(0));
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipherText);
    return new TextDecoder().decode(plain);
  } catch {
    return "[Encrypted message]";
  }
}

channelButtons.forEach((button) => {
  button.addEventListener("click", () => {
    channelButtons.forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    const name = button.dataset.channel;
    channelTitle.textContent = name;
    topic.textContent = channels[name] || "";
    channelInput.placeholder = name === "Lobby" ? "Join a voice channel..." : `Message #${name}`;
  });
});

composer.addEventListener("submit", (event) => {
  event.preventEventDefault?.();
});

composer.addEventListener("keydown", async (event) => {
  if (event.key !== "Enter" || event.shiftKey) return;
  const input = channelInput;
  const text = input.value.trim();
  if (!text) return;
  event.preventDefault();

  const encrypted = await encryptText(text);
  await fetch("/api/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel: channelTitle.textContent, ...encrypted })
  }).catch(() => {});

  const message = document.createElement("div");
  message.className = "message";
  message.innerHTML = `
    <div class="avatar self">SC<span class="status-dot"></span></div>
    <div class="message-body">
      <div class="message-head"><strong>secureuser</strong><time>Just now</time></div>
      <p></p>
    </div>`;
  message.querySelector("p").textContent = text;
  messageList.appendChild(message);
  input.value = "";
  messageList.scrollTop = messageList.scrollHeight;
});

document.querySelectorAll(".server-button").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".server-button").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
  });
});

async function loadEncryptedMessages() {
  try {
    const response = await fetch("/api/messages");
    if (!response.ok) return;
    const payloads = await response.json();
    for (const payload of payloads) {
      if (payload.channel !== channelTitle.textContent) continue;
      const text = await decryptText(payload);
      const message = document.createElement("div");
      message.className = "message";
      message.innerHTML = `
        <div class="avatar self">SC<span class="status-dot"></span></div>
        <div class="message-body">
          <div class="message-head"><strong>secureuser</strong><time>Encrypted</time></div>
          <p></p>
        </div>`;
      message.querySelector("p").textContent = text;
      messageList.appendChild(message);
    }
  } catch {}
}

loadEncryptedMessages();
