# Realtime & WebSocket Security

**When this matters** — Any persistent or streaming connection that pushes data to clients or accepts client messages outside the request/response model: WebSockets (`ws://`/`wss://`, Socket.IO, SignalR, Phoenix Channels, ActionCable, GraphQL subscriptions), Server-Sent Events (`text/event-stream`), and WebRTC (data channels, media, signaling). These channels bypass much of the HTTP security model you rely on — most critically, **the WebSocket handshake is exempt from the Same-Origin Policy and CORS**, so a cookie-authenticated socket is open to cross-site hijacking unless you explicitly defend it.

## Threats

- **CSWSH — Cross-Site WebSocket Hijacking (CWE-1385, "Missing Origin Validation in WebSockets").** A WebSocket handshake is a plain HTTP `Upgrade` GET that the browser sends with ambient cookies attached — and it is **NOT** governed by CORS or the Same-Origin Policy. A malicious page can open `new WebSocket("wss://victim.app/ws")`; the victim's session cookie rides along and the socket authenticates as them. This is CSRF for sockets, but worse: it is **bidirectional** (the attacker reads the full server→client stream, not just fires a blind write). `SameSite=Lax/Strict` cookies and CSRF synchronizer/double-submit tokens do **not** protect the handshake on their own.
- **Missing/weak handshake authn (CWE-306/CWE-287).** Endpoints that accept any `Upgrade` and only check auth "later," or never. Sockets are long-lived, so a single missed check persists for the connection's lifetime.
- **Broken per-message / per-channel authorization (CWE-862/CWE-863).** Authenticating the connection but then trusting any `{ "subscribe": "room:admin" }` or `{ "channel": "user:42" }` the client sends → cross-tenant data leakage and IDOR over the socket (e.g. subscribing to another user's notification room).
- **Stale authorization on long-lived connections (CWE-613).** Permissions revoked, role downgraded, user banned, password changed, or session logged out — but the open socket keeps streaming because authz was checked only once at connect time.
- **Realtime/stored XSS via chat & presence (CWE-79).** Messages relayed to other clients and rendered with `innerHTML`/`v-html`/`dangerouslySetInnerHTML` execute attacker script in every recipient's browser. Realtime amplifies impact (instant fan-out, persistent rooms).
- **Injection through message payloads (CWE-89/CWE-78/CWE-94).** Socket frames are untrusted input just like HTTP bodies — they reach SQL, command exec, template, and deserialization sinks. Easy to forget because there's no familiar route handler.
- **DoS / resource exhaustion (CWE-400/CWE-770).** No max frame/message size → memory blowup; no per-connection or per-message rate limit → flooding; unbounded connections per user/IP → socket and FD exhaustion; slow-loris-style idle connections; unbounded server→client buffering when a client reads slowly (backpressure).
- **Unencrypted transport (CWE-319).** `ws://` and plaintext SSE expose tokens and data to network attackers; mixed content. Always `wss://`/HTTPS.
- **Compression side channels.** WebSocket `permessage-deflate` with attacker-influenced + secret data in the same context enables CRIME/BREACH-style leakage.
- **SSE-specific.** Long-lived `EventSource` cannot send custom headers (no `Authorization`), tempting devs to auth via query-string token (logged everywhere) or cookie-only (CSRF-readable cross-site). `EventSource` always sends credentials per CORS rules but the stream itself is same-origin-restricted for cross-origin reads — still, token-in-URL leakage is the common flaw.
- **WebRTC-specific.** Unauthenticated **TURN credentials** handed to clients enable relay abuse/bandwidth theft (CWE-269); the **signaling channel** (SDP/ICE exchange) is app-defined and frequently unauthenticated → call hijacking/injection; SDP/ICE candidates leak internal IPs; insecure data channels carry the same injection/XSS risks as WebSockets.
- **GraphQL-subscription-specific (CWE-770/CWE-400).** Subscriptions are long-lived sockets: introspection left on in prod leaks the schema; deeply nested/recursive subscription documents and **alias/query batching** multiply work and bypass per-request rate limits over a single connection; field-level authz gaps in resolvers leak data the client should never receive. Apply depth/complexity/cost limits and per-field authz to subscription resolvers, not just HTTP queries.

## Secure defaults

- **Validate the `Origin` header on every WebSocket handshake against a strict server-side allowlist.** Reject the upgrade (HTTP 403, close before accept) if `Origin` is absent (when you expect a browser) or not allowlisted. This is the primary CSWSH defense. Do **not** allowlist `null` or reflect the origin.
- **Authenticate the handshake with a credential the browser does NOT attach automatically.** Use a short-lived, single-use connection ticket/token minted by an authenticated HTTP endpoint and passed in the `Sec-WebSocket-Protocol` subprotocol header or as a one-time query param, then validated server-side before `accept`. Bind the ticket to the session and expire it in seconds. **Cookies alone are insufficient** — they are exactly what makes CSWSH work. Origin check + non-ambient token together.
- **Authorize at three layers:** (1) the handshake (is this principal allowed a socket at all?), (2) each subscribe/join to a channel/room (does this principal own/belong to `room:X`?), (3) each inbound message/command (is this action permitted on this resource now?). Never derive the principal from a client-supplied `user_id`/`room` field — derive it from the validated connection identity.
- **Re-check authorization on long-lived connections.** Subscribe to session-revocation / role-change events and force-close or re-authorize affected sockets. At minimum, re-validate the session/token on a timer and on every sensitive action, and cap connection lifetime (force periodic re-handshake). Tie socket lifetime to token expiry.
- **Treat every inbound frame as hostile input.** Validate against a schema (type, enum, length, range) and reject unknown fields before processing. Parameterize queries, avoid shells, no deserialization of untrusted frames into objects — same rules as HTTP bodies.
- **Context-encode at the render sink, not on receipt.** Relay messages as data; let each client render with auto-escaping (`textContent`, React text binding). If HTML is required, sanitize with an allowlist (DOMPurify) at render time. Never broadcast raw HTML.
- **Enforce limits:** max message/frame size (e.g. 64 KB–1 MB per app need), per-connection message rate limit, max concurrent connections per user and per IP, idle/ping timeout to reap dead sockets, and connection establishment rate limit. Apply backpressure / drop or disconnect slow consumers.
- **Use `wss://` / HTTPS only.** Enforce TLS; never `ws://` in production. Pin a modern minimum (TLS 1.2+, prefer 1.3) and never disable certificate/hostname verification on a client-side socket (no `rejectUnauthorized:false`, `InsecureSkipVerify`, trust-all `TrustManager`). Disable or carefully scope `permessage-deflate` when secrets share a frame context.
- **GraphQL subscriptions:** disable introspection in production, enforce query depth/complexity/cost limits on subscription documents, cap or disable alias/query batching (so it cannot bypass per-message rate limits), and apply field-level authz inside every resolver — not just at the HTTP layer.
- **SSE:** authenticate with the same session/token model; prefer same-origin + cookie session **plus** a CSRF/origin check, or a short-lived bearer token sent via `fetch`-based SSE (so you can set `Authorization`) rather than a raw `EventSource` with a token in the URL. Validate `Origin`/`Referer` on the SSE request. Set read timeouts and per-user stream caps.
- **WebRTC:** mint **ephemeral, per-user TURN credentials** (time-limited HMAC username/password per the TURN REST API scheme, `draft-uberti-behave-turn-rest`, supported by coturn's `use-auth-secret`), never ship static long-lived TURN secrets to clients. Authenticate and authorize the **signaling** channel (it is your WebSocket/SSE — secure it as above). Validate/limit SDP and ICE candidates; consider an ICE policy that avoids leaking host candidates where privacy matters.
- **Log security events** (rejected origins, failed handshake auth, authz denials, rate-limit trips, oversized frames) without logging tokens or message PII.

## Patterns & anti-patterns

**CSWSH — validate Origin + non-cookie token at the handshake (Node / `ws`)**
```js
// ❌ accepts any upgrade; auth "by cookie" → cross-site page can hijack the session
const wss = new WebSocketServer({ server });
wss.on('connection', (ws, req) => { ws.user = sessionFromCookie(req); /* ... */ });

// ✅ allowlist Origin, then verify a short-lived ticket NOT auto-sent by the browser
const ALLOWED = new Set(['https://app.example.com']);
const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', async (req, socket, head) => {
  if (!ALLOWED.has(req.headers.origin)) return socket.destroy();        // CSWSH defense #1
  const ticket = req.headers['sec-websocket-protocol'];                  // not a cookie
  const principal = await redeemConnectTicket(ticket);                   // single-use, ~30s TTL
  if (!principal) return socket.destroy();                               // CSWSH defense #2
  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.principal = principal; wss.emit('connection', ws, req);
  });
});
```
```js
// Client obtains the ticket from an authenticated HTTPS call first, then:
const t = await (await fetch('/api/ws-ticket', { credentials: 'include' })).text();
new WebSocket('wss://app.example.com/ws', [t]); // ticket rides in Sec-WebSocket-Protocol
```

**Per-channel authorization — never trust the client's room name (pseudocode)**
```js
// ❌ subscribes the socket to whatever room the message names → cross-tenant leak (IDOR)
ws.on('message', (m) => { const { subscribe } = JSON.parse(m); rooms.join(ws, subscribe); });

// ✅ authorize the principal against the requested room every subscribe
ws.on('message', async (m) => {
  const msg = MessageSchema.parse(JSON.parse(m));            // validate shape first
  if (msg.type === 'subscribe') {
    if (!(await canAccessRoom(ws.principal, msg.room))) return ws.close(4403, 'forbidden');
    rooms.join(ws, msg.room);
  }
});
```

**Stale authz — re-check on long-lived sockets (pseudocode)**
```js
// ❌ authorized once at connect; banned/role-changed users keep streaming forever
// ✅ react to revocation + periodically re-validate + cap lifetime
bus.on('session-revoked', (sid) => closeSocketsForSession(sid, 4401, 'session ended'));
bus.on('role-changed',   (uid) => reauthorizeSubscriptions(uid));
setInterval(() => { for (const ws of wss.clients)
  if (Date.now() > ws.principal.exp * 1000) ws.close(4401, 'token expired'); }, 30_000);
```

**Realtime XSS — relay as data, encode at the sink (browser)**
```js
// ❌ stored/realtime XSS: every recipient executes the sender's script
socket.onmessage = (e) => { chatLog.innerHTML += JSON.parse(e.data).text; };
// ✅ inert text node; no HTML parsing
socket.onmessage = (e) => {
  const li = document.createElement('li');
  li.textContent = JSON.parse(e.data).text;   // auto-escaped
  chatLog.append(li);
};
// React: <li>{msg.text}</li>  — never dangerouslySetInnerHTML with relayed content
```

**Message validation, size & rate limits (Node / `ws`)**
```js
// ❌ unbounded: huge frames OOM the server, floods saturate CPU
new WebSocketServer({ server });
// ✅ cap payload, disable risky compression, throttle per connection
const wss = new WebSocketServer({ server, maxPayload: 64 * 1024, perMessageDeflate: false });
wss.on('connection', (ws) => {
  ws.isAlive = true; ws.on('pong', () => (ws.isAlive = true));   // idle reaper below
  const bucket = tokenBucket({ capacity: 20, refillPerSec: 10 });
  ws.on('message', (data) => {
    if (data.length > 64 * 1024) return ws.close(1009, 'too big');
    if (!bucket.take()) return ws.close(1008, 'rate limit');
    handle(ws, MessageSchema.parse(JSON.parse(data)));           // schema-validated
  });
});
// reap dead/idle sockets so half-open connections don't accumulate (DoS)
setInterval(() => { wss.clients.forEach((ws) => {
  if (!ws.isAlive) return ws.terminate(); ws.isAlive = false; ws.ping();
}); }, 30_000);
```

**Max connections per user (DoS) — pseudocode**
```js
// ✅ enforce a per-principal connection cap at accept time
const counts = new Map();
function admit(uid) {
  const n = (counts.get(uid) || 0);
  if (n >= 5) return false;                 // cap concurrent sockets per user
  counts.set(uid, n + 1); return true;
}
```

**Spring (Java) — restrict allowed origins on the STOMP/WebSocket endpoint**
```java
// ❌ setAllowedOriginPatterns("*") (or withSockJS() defaults) → any site can connect
registry.addEndpoint("/ws").setAllowedOriginPatterns("*");
// ✅ explicit origin allowlist; pair with a non-cookie auth token on CONNECT
registry.addEndpoint("/ws").setAllowedOrigins("https://app.example.com");
// + a ChannelInterceptor that validates a token on STOMP CONNECT and authorizes each SUBSCRIBE
```

**SSE — don't put the token in the URL; validate origin (browser + Node)**
```js
// ❌ token leaks into server logs, proxies, browser history, Referer
new EventSource(`/stream?token=${jwt}`);
// ✅ fetch-based SSE lets you send Authorization and omit ambient cookies
const res = await fetch('/stream', { headers: { Authorization: `Bearer ${jwt}` } });
// server: verify bearer token AND check Origin/Referer; set per-user stream cap + timeout
```

**WebRTC — ephemeral TURN credentials, not static secrets (Node)**
```js
// ❌ shipping a long-lived shared TURN secret/password to every client → relay abuse
const ice = [{ urls: 'turn:turn.example.com', username: 'svc', credential: STATIC_SECRET }];
// ✅ time-limited HMAC credential per the TURN REST API (draft-uberti-behave-turn-rest); expires fast, per user
const ttl = 600, username = `${Math.floor(Date.now()/1000) + ttl}:${userId}`;
const credential = crypto.createHmac('sha1', TURN_SHARED_SECRET).update(username).digest('base64');
res.json({ iceServers: [{ urls: 'turns:turn.example.com:5349', username, credential }] });
// and: authenticate the SIGNALING socket; validate/limit SDP & ICE before relaying to a peer
```

## Checklist

- [ ] Handshake validates `Origin` against a strict server-side allowlist; absent/`null`/non-listed origins are rejected before `accept` (CSWSH / CWE-1385).
- [ ] Connection is authenticated with a credential **not** auto-attached by the browser (short-lived single-use ticket / subprotocol token / bearer), not by cookie alone.
- [ ] Principal is derived from the validated connection identity — never from a client-sent `user_id`/`tenant`/`room` field.
- [ ] Authorization enforced at handshake, at each channel/room subscribe/join, and per inbound message/command (no trust-the-payload subscriptions).
- [ ] Long-lived sockets re-check authz: revoked sessions/roles force close or re-authorize; lifetime capped to token expiry; periodic re-validation.
- [ ] Every inbound frame is schema-validated (type/enum/length/range, unknown fields rejected) and routed to parameterized/shell-free/no-deserialize sinks.
- [ ] Relayed content is rendered as text/auto-escaped (or DOMPurify-sanitized) at every client — no `innerHTML`/`v-html`/`dangerouslySetInnerHTML` on socket data (realtime/stored XSS).
- [ ] Max frame/message size enforced; oversized frames closed (1009).
- [ ] Per-connection and per-message rate limiting; per-user and per-IP max concurrent connections; connection-establishment throttle.
- [ ] Idle/ping-pong timeout reaps half-open sockets; backpressure handles slow consumers; server→client buffers bounded.
- [ ] Transport is `wss://`/HTTPS only; `permessage-deflate` disabled or scoped where secrets share a frame (CRIME/BREACH).
- [ ] SSE authenticated via token-in-header (fetch-based) or session+origin check — not token-in-URL; per-user stream caps + read timeouts; `Origin`/`Referer` validated.
- [ ] WebRTC TURN credentials are ephemeral/time-limited HMAC (TURN REST API, draft-uberti-behave-turn-rest), never static shared secrets shipped to clients.
- [ ] WebRTC signaling channel is authenticated/authorized; SDP and ICE candidates validated and rate-limited before relay.
- [ ] Security events logged (rejected origins, failed handshakes, authz denials, rate-limit/size trips) without tokens or message PII.

## Tooling & CI checks

- **SAST:** Semgrep / CodeQL / Snyk Code rules to flag handshakes with no origin check, `verifyClient`/`checkOrigin` returning `true`, wildcard origins (`setAllowedOrigins("*")`, `cors:{origin:'*'}`), token-in-URL, client-named room joins without an authz call, and realtime XSS sinks fed by `onmessage`. Reuse the broader transport rules too (disabled TLS verification on client sockets: `rejectUnauthorized:false`, `InsecureSkipVerify`, trust-all `TrustManager`).
- **DAST / fuzzing:** OWASP ZAP and Nuclei templates against a staging deploy; Burp Suite (with the Autorize extension) to test per-channel/per-object authz over the socket; InQL / graphql-cop for GraphQL-subscription introspection and depth abuse. Manually verify CSWSH by attempting a handshake from a disallowed `Origin`.
- **Spec/contract:** if frames follow a published schema (e.g. AsyncAPI / JSON Schema), validate inbound messages against it in code and lint the spec in CI (reject unknown/extra properties).
- **TLS:** testssl.sh / SSLyze against the `wss://` endpoint; gate on protocol < TLS 1.2, weak ciphers, expiring certs.
- **CI gates:** fail the build on SAST findings above; add an authz regression test per role/tenant that asserts a forbidden `subscribe`/`join` is rejected (close code 4403) and that a revoked session forces socket close; assert `maxPayload`/`maxHttpBufferSize`, a per-connection rate limit, and a per-user connection cap are configured; assert no `ws://` literal or token-in-URL ships to production.

## Red flags to grep for

- **No origin check on upgrade:** `new WebSocketServer(` / `WebSocket.Server(` / `noServer` paths with no `req.headers.origin` / `Origin` comparison; `verifyClient` absent or `return true`; `checkOrigin` returning `true` (Tornado); `OriginValidator`/`AllowedHostsOriginValidator` missing (Django Channels); `setAllowedOrigins("*")` / `setAllowedOriginPatterns("*")` (Spring); `cors: { origin: '*' }` or `origin: true` (Socket.IO).
- **Cookie-only / no real handshake auth:** session read from cookie inside `connection` with no token; `handleUpgrade` with no auth before it; SignalR/ActionCable channels without `identified_by`/auth in `connect`.
- **Token in URL (SSE/WS):** `new EventSource('...?token='`, `new WebSocket('...?token='`, `?access_token=` / `?jwt=` in socket/stream URLs.
- **Trusting client-named channels:** `join(msg.room)`, `subscribe(data.channel)`, `socket.join(req.body.` without an authorization check; principal taken from `msg.userId`/`payload.user`.
- **Authz only at connect:** a single auth check in `connection`/`connect` with no re-validation, no `session-revoked`/`role-changed` handling, no token-expiry close.
- **Realtime XSS sinks:** `.innerHTML +=` / `.innerHTML =` / `insertAdjacentHTML(` / `v-html` / `dangerouslySetInnerHTML` / `document.write(` fed by `onmessage` / `EventSource` / `socket.on(` data.
- **Missing limits:** `WebSocketServer(` without `maxPayload`; no `maxHttpBufferSize` (Socket.IO); no rate limiter / token bucket on `message`; no `ping`/`pong` heartbeat or idle timeout; no per-user connection cap; `perMessageDeflate` enabled with sensitive data.
- **Plaintext transport:** `ws://` literals (non-localhost), `EventSource('http://`, mixed-content stream URLs.
- **Disabled TLS verification on client sockets:** `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED` on a `WebSocket`/`ws` client, `InsecureSkipVerify: true` (Go), a trust-all `TrustManager`/`HostnameVerifier` returning `true` (Java/Android) on outbound `wss://` connections.
- **GraphQL subscriptions:** `introspection: true` / `graphiql: true` in prod, no `depthLimit`/`costAnalysis` on the subscription schema, alias/query batching enabled with no per-message rate limit, resolvers with no field-level authz check.
- **Injection over sockets:** `onmessage`/`on('message'` data flowing into `query(\`...${`, `exec(`, `eval(`, `pickle.loads`, `JSON`→ORM bind without a schema.
- **WebRTC:** static `credential:`/`password:` on `iceServers` / `turn:` config shipped to clients; signaling `socket.on('offer'|'answer'|'candidate'` relayed without auth/validation; `turn:` (not `turns:`) for sensitive media.
