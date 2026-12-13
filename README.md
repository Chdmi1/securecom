# SecureCord

A Discord-inspired chat prototype with accounts, encrypted public channels and direct messages, and browser voice calls.

## Run locally

```sh
npm ci
npm start
```

Open `http://localhost:3000`. Create an account, then enter the server passphrase. Everyone who should read the same messages must enter the same passphrase; share it through a separate trusted channel. Public and direct messages use browser-side AES-GCM encryption and the server receives only ciphertext. Select an online person in the member list to start a private conversation; past conversations appear in the sidebar.

Voice calls use browser WebRTC audio in a shared voice room. Participants select the call button while signed in; the browser will ask for microphone access. Calls require HTTPS (or localhost). Microphone access is enabled by the app's Permissions Policy. Public STUN is used by default; networks that block peer-to-peer connections need a TURN relay.

To enable TURN with a coturn server configured for shared-secret authentication (`use-auth-secret`), set `TURN_URLS` to comma-separated relay URLs and `TURN_SHARED_SECRET` to coturn's `static-auth-secret`. For example, `TURN_URLS=turn:turn.example.com:3478?transport=udp,turns:turn.example.com:5349?transport=tcp`. The server issues one-hour, username-bound TURN credentials to signed-in users; never set these variables to a static TURN username/password.

## Render

Create a Blueprint from this repository and apply `render.yaml`. Each commit to `main` triggers a redeploy.

## Prototype limitations

Accounts, sessions, and encrypted message history currently live in server memory. They are lost when the service restarts or redeploys, and multiple server instances do not share state. The shared passphrase is not tied to account identity: anyone who learns it can decrypt the channel history, and removing a user does not revoke their key. Use a strong passphrase and do not use this prototype for sensitive conversations. Production use needs durable shared storage, abuse protections, and a TURN service for reliable calls across restrictive networks.
