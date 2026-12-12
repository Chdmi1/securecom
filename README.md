# SecureCord

A Discord-inspired chat prototype with accounts, live encrypted text channels, and browser voice calls.

## Run locally

```sh
npm ci
npm start
```

Open `http://localhost:3000`. Create an account, then enter the server passphrase. Everyone who should read the same messages must enter the same passphrase; share it through a separate trusted channel. Messages use browser-side AES-GCM encryption and the server receives only ciphertext.

Voice calls use browser WebRTC audio. Allow microphone access and keep the app open over HTTPS (or localhost). This prototype uses public STUN servers and has no TURN relay, so calls may not connect on some networks.

## Render

Create a Blueprint from this repository and apply `render.yaml`. Each commit to `main` triggers a redeploy.

## Prototype limitations

Accounts, sessions, and encrypted message history currently live in server memory. They are lost when the service restarts or redeploys, and multiple server instances do not share state. The shared passphrase is not tied to account identity: anyone who learns it can decrypt the channel history, and removing a user does not revoke their key. Use a strong passphrase and do not use this prototype for sensitive conversations. Production use needs durable shared storage, abuse protections, and a TURN service for reliable calls.
