# Security model

What auth-provider 0.19 guarantees, and what it leaves to the deployment. Each guarantee holds only while the conditions in "Left to you" hold. What each shape of deployment can count on, which of it a test shows, and what is not shown yet, is in [Guarantees by deployment](deployment-guarantees.md).

## Contents

- [Trust assumptions](#trust-assumptions)
- [Promises across modules](#promises-across-modules)
- [Revocation delays](#revocation-delays)
- [Boot](#boot)
- [Secrets and logs](#secrets-and-logs)
- [Requests and proxies](#requests-and-proxies)
- [Browsers: sessions, cookies and CSRF](#browsers-sessions-cookies-and-csrf)
- [Tokens](#tokens)
- [Client authentication](#client-authentication)
- [Sender-constrained tokens](#sender-constrained-tokens)
- [Passkeys bound to a device](#passkeys-bound-to-a-device)
- [Rate limits](#rate-limits)
- [Upstream identity providers](#upstream-identity-providers)
- [Outbound requests](#outbound-requests)
- [Storage](#storage)
- [Audit](#audit)
- [Keys](#keys)

## Trust assumptions

Every guarantee here rests on what the deployment does. Each section's "Left to you" says it where it applies; this gathers them by what the deployment must do.

- **Its proxy strips what clients forge.** It strips or overwrites `X-Forwarded-For`, the forwarded scheme and the client-certificate header that clients send, and `http.trusted-proxies` names it ([Requests and proxies](#requests-and-proxies)).
- **Its host clocks, the store's hosts' among them, are synchronized (NTP).** Sessions, codes, tokens, lockouts, key expiry and a subject's revocation are judged on each host's clock, with nothing allowed for skew between hosts: a revocation is compared in whole seconds, so what was made just before it on a host whose clock runs ahead can count as made after it and outlive it ([runbook](runbook.md#before-you-deploy)). A subject's revocation boundary is placed on the store's clock and compared with times from the provider's hosts, so a host ahead of the store by d leaves d of a window and one behind it refuses d more. Keep them as close as NTP allows; no allowance between hosts is promised.
- **What it terminates, it protects.** TLS is terminated in front of the app, which speaks plain HTTP behind it.
- **The layer in front keeps the operational routes inside.** The layer that terminates TLS (an ALB, nginx, an Ingress…) keeps `/metrics` (`metrics-prometheus.path`) unreachable from outside the deployment, and lets only the orchestrator and the load balancer reach `/readyz` and `/_healthcheck` ([Requests and proxies](#requests-and-proxies)).
- **An outbound proxy checks where names lead.** With `outbound.proxy` set, the proxy resolves names and refuses the addresses `outbound` would refuse ([Outbound requests](#outbound-requests)).
- **Its egress proxy or platform checks the revocation of the certificates Redis's and the SMTP relay's TLS clients meet.** Those connections check a certificate's chain and name, never whether it was revoked; where nothing in front checks it, the operator accepts that risk. `outbound` checks its HTTPS peers' revocation by CRL itself where `outbound.revocation.hosts` lists their CRL hosts, warning in 0.20 of what it finds revoked or cannot confirm ([Outbound requests](#outbound-requests)).
- **The TLS servers it names do not turn on it, nor does who answers for them on the way.** A server the app connects to over TLS, and whoever can answer in its place on the network path, can hold the app's process during the handshake, the process answering nothing else meanwhile. That holds for each destination the operator or a registered client names: an IdP, a client's key set or back-channel logout URI, an assertion's issuer, a revocation host of `mtls`, Redis, the SMTP relay. Register clients you trust so far, and reach these over a network you trust so far. A destination an outside party chooses is kept apart ([Outbound requests](#outbound-requests)).
- **Plain-text peers are on a trusted network.** What goes to a `plain-internal` pair, and to Redis where it is reached in the clear, is readable and changeable on the way: such peers sit on a network trusted against both.
- **Redis keeps what it is checked to keep.** Its persistence stays as it was at boot, the replicas persist too, and a lagging replica is never promoted ([Storage](#storage)).
- **An upstream's word on its own authentication is trusted as far as it is mapped.** An IdP's `amr` and `auth_time` count as the IdP says, for what `federation.idps.<name>.upstream-amr` maps and the fresh-login allowance lets in ([Upstream identity providers](#upstream-identity-providers)).
- **A signer key ledger answers the keys signers hold now.** `signer-keys-http` asks for each assertion and keeps nothing between them, so a key the ledger still answers still signs.
- **A ledger that names hardware checked it, and tells devices apart.** With `device-passkeys`, a ledger answers `hardware` only where it checked, as each key of the answer was enrolled, that hardware holds it and does not give it out, and never gives two devices one signer: `hwk`, and which device a passkey was registered on, rest on it ([Passkeys bound to a device](#passkeys-bound-to-a-device)).
- **Its origin's other subdomains are its own.** Double-submit CSRF protection relies on them being unable to set the cookie ([Browsers](#browsers-sessions-cookies-and-csrf)).
- **Its configuration and its credentials are its own.** The configuration files and environment that hold secrets are readable only by the app, and whoever writes them is trusted; each ledger's `credential` is known only to the app and that ledger.
- **What it composes from outside the release is its own to hold.** [Packages outside the release](outside-modules.md#what-is-and-is-not-checked) says what is checked of such a package and what is not, and how such an app is run.
- **What it asks of it is in place.** The runbook's [Before you deploy](runbook.md#before-you-deploy) lists what the deployment must provide.

Every setting that weakens a guarantee, its default and what it loosens, is listed in Attack surface's [Settings that weaken a guarantee](attack-surface.md#settings-that-weaken-a-guarantee); a promise names only the choices that change its own statement.

## Promises across modules

Each promise below holds across every module composed. Each names what keeps it (a contract, a check at boot, a guard rule) and the conformance scenes that test it, by area and scene; where no scene tests a part yet, it says so. An exception is never silent: it is a declaration, in a package manifest or on a route, and the [route reference](routes.md) lists the routes' reasons.

1. **Closing a session closes every path for the tokens issued from it.**
   - Kept by: `session-participants`' participants, which `session-lifecycle` calls on every close through `session`'s `closingParticipants`, refusing to boot without it: `session-tokens` revokes every access token recorded to the session, those a refresh family bound to it issued among them, and `code-grant` voids a code whose session ended. A refresh family bound to the session is refused at its next use, as its grant reads the session before each round and again once the token is issued.
   - Scenes: code ("tokens and logout", "a logout the client starts", "telling the session's clients", "refresh: what a token may do", "session grant", "OpenID Connect userinfo"), exchange ("token exchange of a session's token"), federation ("federation tokens: refusals").
   - A close left pending is not done: the session stays closing until every participant has finished. Each host sweeps every `session-lifecycle.sweep-interval`, and takes a pending close up again once its retry time comes: after half its age so far, from the sweep interval up to an hour, and `logout` and RP-initiated logout answer it `503`, never as logged out. That `503` answers a request naming the session, by its cookie or by RP-initiated logout's hint, however often it is sent again; `/session/logout` sent again from a browser whose cookie the first answer cleared names no session and is answered `200`, as with no cookie, while the sweep finishes the close and the session's tokens end then.
   - No scene yet for a device approval. A session that ends by expiry alone calls no participant.
   - A session that ends by its lifetime leaves no token past it: each token issued from a session expires no later than the session's end, as the lifetime in force when it is issued sets it.
   - Does not hold for a session the cap pushed out while the store failed to keep its close: it ends in its record without its participants and without a back-channel logout notice, then or at a later revocation, and its access tokens live until they expire, at most to the session's own end ([design.md's Decisions](design.md#decisions)); revoking the subject ends them where `subject-tokens` is composed.
   - One exception: shortening `session-lifecycle.lifetime` ends the sessions it now covers when they are next read, without their participants, and the tokens issued before then keep their earlier expiry.
   - Bridges such as `session-tokens` come in every app composed through `combinations`; an app composed by hand must compose them itself, or the promise does not hold for what they join.
2. **`prompt=login` and `max_age` are met only by a fresh authentication.**
   - Kept by: `reauth`'s re-authentication record, which `authorize` makes for the request and takes once; `session` never counts an authentication time it does not know as fresh. The record meets `prompt=login` and `max_age=0`; any other `max_age` is checked as the last step before the code is issued (re-reading the session and the client and writing the claims selection and the code after that check are not counted), after every step the request went through, consent included, so a record never stands for an age past it.
   - Scenes: code ("password logins meeting a client's demand for a fresh login"), federation ("federation logins meeting a client's demand for a fresh login", and the freshness scenes through Google and Apple).
   - One exception, through an upstream: a login the upstream says came within its fresh login allowance before the demand counts as fresh, even where the upstream did not authenticate again (`federation`'s card, "Fresh enough"). The login page hands `prompt=login` and `max_age` to the upstream, which asks the user again where it honours them. To narrow the allowance, set `federation.idps.<name>.fresh-login-allowance` for that IdP (by default its `clock-skew`); the id_token is still checked under `clock-skew`. The session keeps the upstream's time, lifted to the round trip's start where it is within the allowance before the start's second, and the ID token's `auth_time` is that time; the code is issued only where that time is within `max_age`, checked as the last step before the code is issued with no allowance added, and a later request in the same session is measured from it the same way. So a login whose age at the callback falls between `max_age` and `max_age` plus the allowance, and was not lifted to the start, passes the callback and is refused `login_required` when the code would be issued.
   - It narrows only how far back a reported login time reaches. At `0s`, a login in the second `prompt=login` was asked in still counts, as that check compares whole seconds. A max age is compared to the millisecond, `auth_time + allowance + max_age >= now`, so at `0s` `max_age=0` refuses a login before the callback, even in its second. A time ahead of ours that `clock-skew` lets the id_token carry counts, and the time is the upstream's word: one that ignores `prompt=login` and reports a new time passes.
   - Declared limits: the time a request spends at consent or a step-up counts toward its `max_age`: at consent, one that grows older than it logs in again; back from a step-up older than it, it is refused `login_required`, for the client to ask again. The code it is decided with may be redeemed up to `code-grant.code-lifetime` later. A gate after an upstream login, a second factor say, counts from the upstream's time. `reauth`'s record is bound to the request, not to the browser that asked it.
3. **A dependency that cannot answer never grants anything.**
   - It covers what an authorization decision waits on; a notice sent best effort, such as an audit event or a logout notice to a client, decides nothing.
   - Kept by: `kernel`'s `Unavailable`, which `http-server` answers `503`, or as the route declares; the authorization endpoint, once it trusts the redirect URI and has found the browser's session, answers it to the client by a redirect with `error=temporarily_unavailable`; until it has found the session it sends the client no outage's answer and answers `503` itself, for `prompt=none` too (RFC 9700 §4.11.2). A silent request's refusals before the session (`invalid_scope`, a repeated parameter, an unknown `reauth`) are no outage's answer: they go back to the redirect URI without the session read. A client's own metadata document is no dependency its decision waits on: it is fetched from the client's host, and a fetch that fails or a document refused is no client (`clients-cimd`, `400 invalid_client`), not unavailable, so no client's host decides whether the provider is available.
   - Scenes: each area's "the store failing" scenes (code, exchange, oauth, federation, second factor, passkey), identity ("password login: a user ledger over HTTP"), mtls (the CRL and OCSP outage scenes).
   - Declared exceptions, each the operator's choice: `rate-limit.fail-mode = open` and `mtls.revocation.on-unavailable = allow`.
   - While an issuer's key set cannot be fetched, the last one fetched is still used, up to `external-jwt.key-set-max-age` (`1d` by default) after its fetch.
4. **A subject's revocation boundary refuses everything made before it.**
   - Kept by: `subject-revocation`'s boundaries, which every holder of a subject's state but `consent` compares against, and its followers. Among them, `mfa-revocation` moves `mfa`'s fence, so no second factor's enrollment begun before a revocation binds once the revocation is complete.
   - Does not hold for access tokens not bound to a session where `tokens.subject-check = none` is chosen: they live until they expire. Such a deployment cannot compose `token-exchange`, which refuses to boot, so none is exchanged for a new one. One bound to a session ends with the session the revocation closes.
   - Does not hold for federation grants where `federation-grants.keep-on-subject-revocation` is set and a revocation asks to keep delegations: an established grant then answers only to the `delegations` boundary, which such a revocation leaves where it was.
   - Does not hold for consent grants: a revocation does not end them, so a client agreed to before it is not asked again ([Browsers](#browsers-sessions-cookies-and-csrf)).
   - Does not hold for a token exchanged with an actor, as to the actor's subject: that subject's revocation does not end it. It stands for its subject until it expires, `tokens.access-token-lifetime` or `token-exchange.max-lifetime` at most; the subject's boundary ends it.
   - A session opened before a revocation removes no factor and reissues no codes once the revocation is complete: `mfa-management` reads the subject's fence before the session's last check, and `mfa` compares it in the write. Recovery codes go out only after a last check of the revocation, with nothing waited on after it; a request past that check is one a revocation cannot stop, as for any request already past its checks. This holds as far as each check reads the boundary as it now stands.
   - Bridges such as `mfa-revocation` come in every app composed through `combinations`; an app composed by hand must compose them itself, and without `mfa-revocation` `mfa-flows` refuses to boot, so no enrollment begun before a revocation binds. After an account is taken over, also reset the subject's second factors (`mfa-reset`'s `mfaReset`): a revocation ends what was made before it, while a reset removes the factors themselves. A consent agreed during a takeover stays too.
   - Offboarding a user means removal first, then revocation: a revocation ends what exists, a removal stops what would start. A removal from `users` or its ledger refuses what asks `users`, a passkey grant among them, but a refresh does not ask: a family started before a removal goes on until a revocation or its end. A revocation refuses what was made before it, and a login after it, a passkey login on a new challenge among them, answers to `users` alone: in the other order, what starts between the two outlives both. A `jwt-bearer` issuer with `as-is` takes the signer's subject and asks `users` nothing, so neither stops an assertion made after the revocation: that ends when the issuer stops signing for the subject.
   - Scenes: code ("a subject the ledger revokes over HTTP"), exchange ("a subject the ledger revokes: every way to a token", which covers a code redeemed and one not yet, refresh, token exchange, a device code polled and one not yet, and the back-channel logout token), federation ("federation grants: a subject the ledger revokes"), passkey ("passkey login at the token endpoint: the user ledger"), second factor ("second factor: a subject the ledger revokes").
5. **What is used once is used once, on any number of instances.**
   - Kept by: `store`'s take-once writes and each store interface's declared needs; `kernel.deployment = multi` refuses a module that declares itself unsafe on several instances (`store`, the store kept in memory, and `mail`, which only logs mail) or that declares nothing of them. A declaration is its author's word, which the kernel never checks: a module of your own that keeps what is used once in its own process and declares itself safe breaks this promise, unrefused.
   - Does not hold where the operator accepts losing what was used: with a store that does not persist (`store.accept-volatile`), a restart forgets it; with `redis.durability = none`, a crash can lose the latest writes, spent assertion and proof ids and lockout records among them; with `redis.replication = none`, a failover would lose writes.
   - Upgrading from rc.1 leaves a window in which JWT bearer assertions spent and id_tokens exchanged under rc.1 are not seen, as [From 0.18.0-rc.1](migration.md#from-0180-rc1) says.
   - Scenes: code (a code redeemed once, a refresh token rotated once, two concurrent uses), oauth ("refuses a replayed assertion"), device ("decides a code once"), exchange ("an id_token exchanged once, by the token exchange or as a JWT bearer assertion, under faults").
   - Which scenes run two instances, and under which faults, is in [Guarantees by deployment](deployment-guarantees.md#several-instances).
6. **A token bound to a key or a certificate is never used as a bearer token.**
   - Kept by: `sender-binding`, which refuses a bound token presented in another scheme.
   - Scenes: code (userinfo with a DPoP-bound token and with an mTLS-bound one, "refresh: binding a public client's family"), exchange ("token exchange: a binding washed off").
7. **Every request to another server goes through `outbound`.**
   - Kept by: guard G26, which lets product code reach the network only through `outbound` or as its manifest's `network` declares. It reads how the code is written: network modules, clients and DNS resolvers imported, or loaded with `import()` or `require`; any use of `node:child_process`; a module loaded by a name known only at run time; and `fetch`, `WebSocket` and `EventSource` used directly or as a property of the global object, named by a dot or a string literal. What the code's form cannot show (`eval`, a worker, a native add-on, a function passed in from outside, the global object under another name, a property named at run time) is left to review.
   - `outbound` is the gate itself, and declares `network` as `outbound`. Besides it, three packages declare their own reach: `http-server` serves, `mail-smtp` speaks SMTP and `redis` speaks to Redis, each by its manifest's `network`.
   - No scene: the guard checks it.
8. **Secrets appear neither in logs nor in answers, but for what the provider hands out on purpose.**
   - What it hands out on purpose: tokens and codes to the one they are issued to, and a secret a registration shows once to its owner (a one-time password app's secret, recovery codes).
   - Boot refusals name a setting by its key path, never its value. A contribution's name (a route's method and path, a receiver's name) is named as its own, and a name is never a secret: where a setting chooses one, as `metrics-prometheus.path` does, its value is named so.
   - Log lines carry no secret, credential, token, request body or header value, but for header values from a fixed set (such as `Sec-Fetch-Site`). They may carry the identifiers an operator traces a problem by: a peer's or a proxy's address, a host name, a client's id (a metadata document's URL among them), a request's path, and a session's handle.
   - Kept by: `kernel`'s refusals, by key path; a library's `BuildRefused`, whose where and reason it writes as a public diagnostic, never a secret (the kernel checks their form, not what they say); `audit`, whose events carry no token or secret; `http`, which logs a failure by its kind only; and each module's own log lines.
   - Scenes: keys ("refusals about keys"), ops (metrics, readiness, refusals about the operations routes), identity (a ledger's credential at boot), and the audit scenes of the authorization endpoint, client credentials and second factor.
   - No scene reads a running server's log lines.
9. **A browser route that changes state needs CSRF or origin evidence.**
   - Kept by: `csrf`'s policy, marked `own-site` in `http-server.marks`; a route declares whether it changes state and, without such a policy, why it takes other sites' requests, and `http-server` checks the declarations at boot.
   - Scenes: identity (login and logout without evidence), device (the verification interface), federation (the grant question, a link started from another site), code ("session grant: refusals").
   - Declared exceptions: the route reference's "Other sites" reasons, among them RP-initiated logout, a navigation from the client's site that closes without asking only the session the browser holds, where a hint the provider signed names it; any other logout asks the person on the provider's own page, under `csrf`'s policy. Code ("a logout the client starts") checks both. No scene checks the boot check itself.
10. **A `POST` taken before authentication is limited per source.**
    - Kept by: `rate-limit`'s policies, marked `per-source`; a route without one declares why it counts no source.
    - Scenes: oauth ("limits requests to the token endpoint per source"), identity (login attempts per sender), passkey ("passkey login: the options' limit"), ops (the operations routes and request counting).
    - Declared exceptions: the route reference's "Per source" reasons; and, as promise 3 declares, `rate-limit.fail-mode = open`, which lets a request limit pass requests uncounted while the store cannot count (an attempt limit still refuses).

## Revocation delays

How long something revoked can still be used, by where it is checked. **None** means the next check after the revocation is recorded refuses it: a request already past its checks is not stopped (promise 4), and the store or ledger that holds it answers as it now stands, an outage refusing rather than allowing (promise 3). A revocation takes effect when its mark is confirmed: an operation that read or wrote what it revokes before then may finish; every verification and use that starts after it refuses, and a token handed back meanwhile is refused at its next verification and use. A subject's boundary is placed at the deadline of the write that records it, on the store's clock, so it is never earlier than the time the revocation became visible, and a login whose proof began within that write's patience (up to about 11 seconds after the revocation) is refused. An access token tied to no session stands on the time its grant checked its subject's boundary, so a revocation before that time refuses it at its next verification, however the grant's own read of the boundary fared. The one exception for a request started after the mark is an instance still connected to the old primary after a failover (the row below; [Guarantees by deployment](deployment-guarantees.md#availability-when-a-dependency-fails)).

| What is revoked | Where it is checked | Delay | Set by |
|---|---|---|---|
| A subject, for access tokens, with `subject-tokens` composed | Each time this provider verifies a token | None | `subject-revocation` and `subject-tokens` |
| A subject, for access tokens not bound to a session, with `tokens.subject-check = none` | Not checked for the token itself: the revocation closes the subject's sessions, ending the tokens bound to them (promise 1), and leaves the others | Until the token expires | `tokens.access-token-lifetime` (default `1h`) |
| A subject that acted in a token exchange, for the token exchanged with it as the actor | Not checked for that token, which answers to its own subject's boundary | Until the token expires | `tokens.access-token-lifetime`, `token-exchange.max-lifetime` |
| A subject token revoked by id, for the tokens exchanged from it | Not checked for them: each answers to its own subject's family, session and boundary | Until each expires: never past the subject token's own expiry, at most `token-exchange.max-lifetime` where set, else `tokens.access-token-lifetime` (default `1h`) | `token-exchange.max-lifetime`, `tokens.access-token-lifetime` |
| An actor's session closing, or its actor token expiring, for the token exchanged with it | Not checked for that token: the actor's ties only refuse the exchange itself | Until the token expires, as the row above | `token-exchange.max-lifetime`, `tokens.access-token-lifetime` |
| A token revoked by id (`tokens.revocation = denylist`) | Each time this provider verifies a token | None | `tokens.revocation`; with `unsupported`, nothing issued can be revoked |
| Any access token, at a resource server that verifies it itself | That resource server | Until the token expires, unless it asks introspection | `tokens.access-token-lifetime`, for what `issue` applies by default (below) |
| Any access token, at a resource server that asks introspection | Each call | As long as the resource server keeps the answer, at most to its `exp` (RFC 7662 §4) | The resource server |
| A refresh token or its family | Each refresh | None | `refresh` |
| A session | Each read | None; its tokens as promise 1 says | `session` |
| Anything, at an instance still connected to the old primary after a failover | That instance's verification, reading unconfirmed | Until it reconnects (the deployment fences the old primary before promoting a replica); a token exchanged there from a subject token revoked by id since, until that token's own expiry | The deployment |
| A back-channel logout notice | The client, once delivered | No bound: after a failure that can pass (408, 429, a 5xx, the client unreachable) a notice is tried again until `rp-logout.notify-within` (default `1d`), then dropped, and at its failure once its client's failed notices in a window of `notify-within` pass its share (`rp-logout.notices-per-client`), or, where `notify-within` is over a day, those in a part of it pass that part's share; one `outbound` refuses, any other status, or a client gone is settled at once, undelivered | `rp-logout.notify-within` |
| An issuer's or an IdP's key set (`external-jwt`) | Each verification, against the set fetched | Fetched again after an hour; while none can be had, the last set is used until `external-jwt.key-set-max-age` (default `1d`) after its fetch, then unavailable | `external-jwt.key-set-max-age` |
| A JWT bearer signer's key at a ledger (`signer-keys-http`) | Each assertion | None, as far as the ledger answers its current keys | The ledger |
| A client certificate, `mtls.mode = pki` with CRLs | Each binding | Until the CA publishes a CRL that lists it (the CA's delay, outside the app), then until the CRL held is fetched again: a CRL is kept up to `mtls.revocation.crl-ttl` (default `1h`) from its fetch | `mtls.revocation.crl-ttl` |
| A client certificate, `mtls.mode = pki` with OCSP | Each binding | Until the responder answers it revoked (the responder's delay), then until the answer held ends: its `nextUpdate`, never past its signer's expiry, or `mtls.revocation.ocsp-fresh` (default `10m`) after its `thisUpdate` where it gives none | `mtls.revocation.ocsp-fresh` |
| A client certificate, `mtls.revocation.mode = disabled` | Not checked | Until the certificate expires | `mtls.revocation.mode` |
| A client certificate, while revocation cannot be told and `mtls.revocation.on-unavailable = allow` | Not checked during the outage | The outage's length, and `mtls.revocation.failure-lifetime` (default `30s`) after it, while the failure is held (each binding warns) | `mtls.revocation.on-unavailable`, `mtls.revocation.failure-lifetime` |
| A client certificate, `mtls.mode = self-signed` | Never: this mode binds any certificate that parses, without the client's registration, and has no revocation | Until the tokens bound to it expire or are revoked, or a check outside the app (a proxy refusing it) stops it | `tokens.access-token-lifetime`, `tokens.revocation` |
| An outbound request's peer certificate, with `outbound.revocation.hosts` listed | Each TLS connection, before the request goes; 0.20 warns and sends | Until the CA publishes a CRL that lists it (the CA's delay, outside the app), then until the CRL held is fetched again, `outbound.revocation.crl-ttl` (default `1h`) after its fetch; while it cannot be fetched, until the held CRL's next update | `outbound.revocation.crl-ttl`, `outbound.revocation.failure-lifetime` |
| This provider's previous signing key | Each verification | Until the key's `expires-at`, and as long as a resource server keeps the key set it fetched | `keys.previous`, the runbook's [rotation](runbook.md#rotating-the-signing-key) |

Through the two exchange rows above, introspection answers the exchanged token active, as nothing it checks names the token it came from. Nor does the audit: `token.issued` names no parent or child token, subject, session or family, so the tokens exchanged from one cannot be found from it, and none is promised to be. To end them at once, revoke their subject where `subject-revocation-http` is composed (its boundary ends every token for it, [Revoking a user from the ledger](runbook.md#revoking-a-user-from-the-ledger)); without it, the levers are the session, the family, or the token's lifetime; a session or family can be aimed at only with context found elsewhere. Chaining a revocation by id to the tokens exchanged from it is left to a deployment that asks for it (RFC 8693 §2.1 leaves it to each).

To shorten a delay: shorten `tokens.access-token-lifetime`, compose `subject-tokens`, choose `tokens.revocation = denylist`, have resource servers ask introspection, prefer CRLs or OCSP to `disabled` and `on-unavailable = reject` to `allow`, and lower `rp-logout.notify-within` only where a client that cannot be reached by then may keep its session. `tokens.access-token-lifetime` bounds what `issue` applies by default: a `lifetimeSeconds` a grant gives may exceed it, up to a day, and so may token exchange's cap (`token-exchange.max-lifetime`).

## Boot

- **Guaranteed:**
  - In a production deployment (`kernel.environment`, `production` by default), boot refuses what each module declares a production deployment must not hold: a plain-http public origin or issuer, a page on a loopback host over plain http, an `http://localhost` WebAuthn origin. A declaration that throws refuses its module, never showing what it threw.
  - The app serves nothing while any setting is refused. Refusals come in two stages, each reported together by setting path: the preflight's, before anything is built (the sections, the modules' takes, whether each module is safe on several instances (`replicaSafe`), the production checks and duplicate providers); then what a module's build refuses, after the builds' stop hooks have run.
  - Key material has no default.
  - A sample value left in place (`REPLACE-…`) is refused.
- **Left to you:**
  - Keeping the configuration files and environment that hold secrets readable only by the app.
  - Setting `kernel.environment = development` only to try the provider on one machine. Every start there warns `kernel.allowed_in_development` for each value a production deployment would refuse, by its key. Production still takes plain http on a loopback host for an upstream identity provider's browser endpoints, and loopback and private-use redirect and logout URIs for clients.
  - Setting `mail.accept-unsent` only where nothing need be mailed: the logging-only sender sends nothing, so no code or link mailed reaches its user. Every start warns `mail.unsent_accepted`.
  - Setting `mail-smtp.security = none` only for a relay on a network trusted against reading and changing what passes: mail, and the account's password where one is set, go in the clear. Every start warns `mail-smtp.plaintext`.

## Secrets and logs

- **Guaranteed:**
  - A refusal or a log line names a setting, an error's kind or a key path, never a value.
  - The Redis URL, an `Authorization` value, a proxy's credentials, session attributes and outbound answers' bodies are never logged.
  - A secret given as bytes (a sealing key, the DPoP nonce's key) must be strict base64 with at least 8 distinct byte values. The HS256 signing secret is read as `keys.signing.secret-encoding` names (hex, base64 or utf8), and a ledger's `credential` is an RFC 6750 b64token; each needs at least 8 distinct byte values however read, as the `keys` card says.
- **Left to you:** where logs go and who can read them.

## Requests and proxies

- **Guaranteed:**
  - The public origin comes only from configuration, never from `Host` or forwarded headers.
  - `X-Forwarded-For` is followed only from a peer in `http.trusted-proxies`, and at most `http.proxy-hops` deep. The forwarded scheme is taken only as a single value from a trusted peer. `Forwarded` is never read.
  - A forwarded client certificate is read only from a trusted peer.
  - Security headers (CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy: no-referrer`) are set on every answer the app writes. Node's own `400`, `408` and `431`, to a request it cannot read or that comes too slowly, carry none.
- **Left to you:**
  - Terminating TLS. The app speaks plain HTTP behind your proxy; an http public origin needs `http.insecure-origin = true`, which a production deployment refuses, so only with `kernel.environment = development` ([Boot](#boot)); every start then warns `kernel.allowed_in_development` at `http.insecure-origin`.
  - Setting `http.trusted-proxies` whenever a proxy is in front.
  - Keeping `/metrics` (`metrics-prometheus.path`) unreachable from outside the deployment, in the layer that terminates TLS in front (an ALB, nginx, an Ingress…). The app answers it to whoever asks, and its gauges say which dependency is down and Node's exact version (`auth_provider_nodejs_version_info`). `/readyz` and `/_healthcheck` are for the orchestrator and the load balancer only.
  - Making the proxy strip or overwrite `X-Forwarded-For`, the forwarded scheme and the client-certificate header that clients send.
  - Bounding upload rates and connections per client in front. The app bounds a request's headers and the whole request (`http.headers-timeout`, `http.request-timeout`) and the connections it holds (`http.max-connections`), all clients together.
  - Synchronizing host clocks.
  - Accepting that RP-initiated logout with a recent `id_token_hint` closes without asking the session the browser holds, where the hint names that session. Such a hint is taken under any algorithm `oidc.id-token-algorithms` lists, so whoever can forge under the weakest of them can log a browser out whose session's handle they know.
  - The [runbook's list](runbook.md#before-you-deploy) of what the deployment must provide.

## Browsers: sessions, cookies and CSRF

- **Guaranteed:**
  - Each login gets a new session handle, so a session cannot be fixed in advance. The cookie holds an unguessable secret.
  - Where the public origin is https, cookies are `__Host-` and Secure. Cookies are always `Path=/` and `HttpOnly`, and `SameSite=Lax` but for one: the transaction cookie of an upstream identity provider that answers in a posted form is `SameSite=None`, and so always `__Host-` and Secure. Cookies on a plain-http request are not read.
  - Every request that changes state needs same-origin evidence or the double-submit token. An `Origin` or `Referer` naming another origin refuses it with 403, even with the token.
  - Every route declares whether it changes state, and one that does either uses a policy that keeps other sites' requests out and one that limits each source, or says why not; boot refuses a route that does neither. The [route reference](routes.md) lists each route's. A declaration is its owner's claim, not a proof.
  - Revoking a subject's sessions closes each of them.
  - A consent is a grant to the client for the scopes. It does not distinguish audiences: a scope agreed to holds for every audience the client may be issued, and the consent page is not told them.
  - A consent has no end of its own, and the user has no way to withdraw one. A client gone keeps it for when it is back, and a subject's revocation ends what the subject holds, never the grant, so the next login is not asked again.
  - A consent to a client from a metadata document (`clients-cimd`) holds for the document as read, in all its fields. Once the document differs, the user is asked again before any code: nothing agreed to before carries over, a request under `prompt=none` is refused `consent_required`, and a challenge made before the change is `unknown_challenge`, at the consent page's read and at its post alike, which then writes nothing. A document that comes back as it was counts again. A difference is seen when the kept document is next read, at most `clients-cimd.cache-lifetime` after it was read, and sooner where the document's `Cache-Control` says so. A consent kept under no document counts for no such client, so its user is asked once.
  - The consent page's route answers every redirect destination of the client, for every client, in the form `redirect-uris` shows them.
  - With second factors composed, `mfa-entry` holds sessions to them: under `mfa.mode = required` using a session needs one, and changing credentials needs one proven recently (or a recent sign-in while none is held). Where a binding proof can be asked (`mfa-binding-proof`), a recent sign-in does not stand for one while none is held (`mfa_enrollment_required`): a subject's first counting factor, first passkey and first IdP link stand behind that proof, the factor bound through the session's own enrolment, which asks it. Every credentials entry first reads the subject's factors, judged against the witness, so a factor store that cannot answer makes every credentials route unavailable, witness or not. `mfa` refuses to boot without it, whatever the mode, so no app holds factors that sessions are not held to.
  - A passkey registered from a device, with no session, stands behind the device's proof instead ([Passkeys bound to a device](#passkeys-bound-to-a-device)).
- **Left to you:**
  - Keeping other subdomains of your origin from being taken over: double submit relies on them being unable to set the cookie.
  - Ending sessions with revocation, not by waiting out their lifetime, when they must end now.
  - The pages you serve (`authorize.login-page`, `consent.page`, the step-up pages and federation grants' pages): the provider draws none of them. Escaping what they show, from its answers (a client's name, the scopes asked) and from their URL, and the headers they are served with (a content security policy, framing), are yours.
  - Setting `mfa.mode = optional` only where a session may be used with no second factor: every start warns `mfa.not_required`.
  - Setting `mfa-binding-proof.mode = never` only where a first counting factor, passkey or IdP link may be added with nothing proved: every start warns `mfa-binding-proof.never_asked`. Under the default `when-available` with no binding proof composed, none is asked either, and every start warns `mfa-binding-proof.none_available`.
  - Under `mfa.mode = optional`, composing a kind that both counts and adds `mfa` where a binding proof can be asked: without one, a subject signing in without `mfa` and holding no counting factor can register no passkey and link no IdP until a proof given in the session admits `credentials`, and every start warns `mfa-entry.no_first_binding`. Under `required`, boot is refused without one.
  - A `credentials` entry requirement of your own: until a proof given in the session admits `credentials`, a session's own enrolment of a second factor does not ask it, as `mfa-entry`'s rule alone holds that enrolment.
  - Setting `mfa-email.adds-second-factor` only where the mailbox may stand for a second factor: a code by mail then meets a required one, and every start warns `mfa-email.counts_as_second_factor`.
  - Composing `mfa-email` under `mfa.mode = required` without `adds-second-factor`: the code by mail is not taken, and every start warns `mfa.kind_not_taken`, naming the kind, rather than refusing boot.
  - Setting `user-verification = discouraged` (`passkeys`, `mfa-webauthn`) only where holding the authenticator is enough: whoever holds it passes, and every start warns `passkeys.user_unverified` or `mfa-webauthn.user_unverified`.
  - Leaving `login-passkey.counts-as-mfa` on (the default) only where you trust an authenticator's own word that it verified its user: user verification is self-reported, and nothing here checks it. NIST SP 800-63B rev 4 counts a user-verified passkey as AAL2, not AAL3, without attestation. Where you do not trust it, set `counts-as-mfa = false`. Whether the authenticator is asked to verify at all is `passkeys.user-verification`.
  - Naming `webauthn.top-origins` only for pages you trust to frame a ceremony: every start warns `webauthn.framed_by_other_origins`, with their count.
  - Naming a `login-passkey.password-exempt-group` only for members who must keep password logins under `password = refused-when-held`: every start warns `login-passkey.password_exempt_group`.
  - Showing the user every entry of the consent page's `redirect_hosts`, and warning where every one is `loopback`: the provider draws no page, so only yours can ([your consent page](consent-page.md)).
  - Telling your users what a consent reaches: every audience the client may be issued, for as long as the consent lasts, as they have no way here to withdraw it.
  - Setting a registered client's `sections.consent.first-party` only for a client you run: its users are never asked for consent, and every start warns `consent.first_party` with its id.

## Tokens

- **Guaranteed:**
  - With `tokens.revocation = denylist`, a revoked token is refused wherever it is checked.
  - A revocation is answered only once it is stored where it survives a crash and a failover.
  - An outage answers 503, never "inactive" and never a success.
- **Session tokens:** when a session holds more tokens than the store keeps, the oldest is pushed out and revoked. A session near its cap is listed before the add, so a crash leaves it to the sweep; only more concurrent adds than `session-tokens.push-out-margin`, together with a crash, can leave a pushed-out token alive until it expires.
- **Left to you:**
  - Choosing `tokens.revocation`. With `unsupported`, nothing issued can be revoked, every start warns `tokens.revocation_unsupported`, and boot refuses a composition that issues refresh tokens or codes.
  - With `subject-check = none`, a revoked subject's access tokens live until they expire. Every start warns `tokens.subjects_unchecked`.
  - Setting a registered public client's `sections.token-exchange.public-exchange` only where it may exchange authenticating nothing, and `others-tokens` only where it may exchange tokens naming another client: every start warns `token-exchange.public_exchange` or `token-exchange.others_tokens` with its id.
  - Choosing `tokens.access-token-lifetime` (2s to 1d, one hour by default, as 0.18 had). In front of a resource server of high value, 5 to 15 minutes keeps a stolen token's use short; a refresh token renews it. It bounds what `issue` applies by default: a `lifetimeSeconds` a grant gives may exceed it, up to a day, and so may token exchange's cap (`token-exchange.max-lifetime`).
- **Claims a grant adds:** a grant may add claims to the access tokens it issues (`AccessGrant.claims`). The signature covers the whole token, so a resource server cannot tell which claims the provider wrote and which a grant added. Reserved names only keep a grant from overwriting what the provider writes and what a specification gives a meaning; they make no added claim trustworthy. An added claim is what the grant composed asserts: composing a grant entrusts it with what its tokens say. Only `tokens` signs an access token (`at+jwt`); `keys.sign` refuses that type, and `keys.verify` too, so every access token is checked by `verifyAccess`. `verifyAccess` refuses as none of its own a token whose `exp` comes before its `iat`, whose `iat` is over 60 seconds ahead of the clock, or with over a day between them.
  - A refreshed or exchanged token carries no added claim, so an added claim cannot carry a restriction that must hold on: a resource server never reads a missing one as no restriction.

## Client authentication

- **Guaranteed:**
  - A client assertion (`private_key_jwt`) is taken only when its `aud` is the issuer identifier as one string, at every endpoint that authenticates clients, judged before its `jti` is spent. An assertion a client made for another authorization server that names this server's token endpoint is refused (FAPI 2.0 Security Profile §5.3.2.1).
  - Each assertion is taken once per client and `jti`.
- **Left to you:**
  - `sections.client-assertion.accept-loose-audience`, set for a client whose library sends the token endpoint's URL or a list as `aud`. While it is set, an assertion that client gave another authorization server naming this server's token endpoint can be used here first, within what the client is allowed, client credentials included. Each start logs the warning `client-assertion.accept_loose_audience` for each registered client that sets it, and each such assertion is logged as the warning `client-assertion.loose_audience`; remove the setting once that client sends the issuer.
  - Clients putting the issuer identifier they checked, as one string, in their assertions' `aud`, and checking that the `issuer` of the metadata they discover is the URL they asked for (FAPI 2.0 Security Profile §5.3.3.1). Checking the issuer does not keep a malicious server's metadata from naming another server's endpoints; the issuer as `aud` does.

## Sender-constrained tokens

- **Guaranteed:**
  - DPoP:
    - A proof is accepted once (its `jti` is kept where it is never evicted and survives a crash and a failover).
    - `htu` is compared with a URL built from the issuer, never from request headers.
    - A nonce is asked at the token endpoint by default (`dpop.nonce.required = as`), so a proof made ahead is refused there; `never` asks none, and every start warns `dpop.nonce_not_asked`.
    - What proofs keep in the store at a resource is counted per token subject, whatever the key or source: `dpop.proofs` in `dpop.proofs-window`, default 60 in `1m`. A count that cannot be made answers `503`.
  - A token bound to a key or certificate is refused when presented under another scheme, so a binding cannot be stripped.
  - mTLS under `mtls.mode = pki`: choosing a certificate's path checks a bounded number of signatures, and under a certificate the client sent, only where its key is of a bounded shape or it is one of the anchors (`mtls`' card).
- **Not guaranteed:**
  - A total bound on what proofs keep: the count is per subject, so the bound across a deployment is its accounts and clients times `dpop.proofs`.
  - A count of each client's own: a subject's count is shared, so any client holding that subject's token can use it up for the subject's other clients, with nothing captured, and their requests wait until the count's window ends.
  - A subject's count against a captured proof: besides those clients, whoever holds a captured proof with its token can use up that subject's count within `dpop.proof-window`, with the same wait.
  - A count per subject at issuance: what a proof keeps at the token endpoint is bounded per source alone, by that endpoint's limit.
- **Left to you:**
  - Keeping the issuer's path when your proxy forwards requests: a proxy that strips it breaks every DPoP proof.
  - Choosing `mtls.revocation.on-unavailable` (`reject` refuses during a revocation outage; `allow` binds with a warning, and every start warns `mtls.binds_during_outage`). With `mtls.revocation.mode = disabled`, no certificate's revocation is checked, and every start warns `mtls.revocation_unchecked`.
  - The self-signed mTLS mode (`mtls.mode = self-signed`) binds any certificate that parses, with no path to an anchor and no revocation. Every start warns `mtls.self_signed`.
  - Whether a client binds its tokens and how it authenticates are each client's: `sections.sender-binding.required` and the client's `method`. Bearer tokens and `client_secret` stay allowed by default, as a web client with neither DPoP nor mutual TLS is the common one; require binding and an asymmetric method for each client that can hold a key.

## Passkeys bound to a device

`device-passkeys` is for an app that signs in by a key its device holds, as a linked issuer of `jwt-bearer`. The app sends a proof by that key (a device proof) beside a passkey.

- **Guaranteed:**
  - A passkey login says `hwk` only where the passkey was registered from that device, its authenticator says it verified the user (unless `hwk-requires-user-verification` is off), and a key the ledger says is in hardware signed both the device proof, for that login's challenge and client, and the request's DPoP proof. Its token is bound to that key and comes with no refresh token.
  - A device proof that holds without all of that leaves the login what it is without one, `pop` and its refresh token. One that does not hold refuses the login, and a ledger that cannot answer makes it `503`.
  - The ledger is asked for each device proof, at a login, a registration or a removal, so a device revoked there has its next proof refused.
  - A device proof is never taken as an assertion, nor an assertion as a device proof.
  - From a device, a subject holding a passkey as it asks for the options registers another only by using one it holds, with user verification. Under `second-factors = gated` (the default), a subject holding a counting second factor registers none: that is asked again as the passkey is kept.
  - A removal from a device ends the passkey used for it, with user verification, and no other. Under `gated`, a subject holding a counting second factor as it asks removes none so: one bound while the removal runs does not stop it, nor does a revocation.
- **Not guaranteed:**
  - How the passkey itself is kept, or that it and the device are in one place: an assertion carried from another device while the device's key signs says `hwk` too. No attestation is asked, and user verification is the authenticator's word.
  - More than the device's key behind a first passkey. Any key the ledger answers for, in hardware or not, lets in the first passkey of a subject holding no counting second factor, or the next once its last is removed, and that passkey counts as any other: at a browser login it is a second factor too, where its user was verified and `login-passkey.counts-as-mfa` is on, and on its device it can say `hwk`. It outlives the device's revocation, and still logs in without a device proof, as `pop`.
  - That an issuer's `client` confines this. An entry's `client` in `jwt-bearer.issuers` confines the tokens its assertions are issued; once the entry is in `device-passkeys.issuers`, a passkey its devices register logs in at any client allowed the passkey grant and, where the app composes `login-passkey`, into a browser session, from which any client may be authorized.
  - That a proof sent for registration options is used once. Beside no assertion it can be sent again until it expires (`device-passkeys.proof-lifetime`, default `60s`): whoever holds it learns the subject, its user handle and whether it holds a passkey or a second factor, and can register nothing without the device's key. A removal's proof, too, tells until it expires whether the subject holds a second factor, with no passkey used.
- **Left to you:**
  - Setting `device-passkeys.second-factors = none` only where the app keeps no second factors: a subject holding one could then register and remove passkeys from a device, and every start warns `device-passkeys.second_factors_unread`.
  - Setting `device-passkeys.hwk-requires-user-verification = false` only where holding the unlocked device is enough: every start warns `device-passkeys.user_verification_not_required`.
  - Setting `login-passkey.counts-as-mfa = false` where a passkey a device's key let in must not stand for a second factor at a browser login; it holds for every passkey.
  - Telling the user of each passkey registered or removed, revoking a device no longer used before its user's last passkey is removed, and resetting the passkeys of a subject whose device was lost ([runbook](runbook.md#passkeys-registered-from-a-device)).

## Rate limits

- **Guaranteed:**
  - With the default `rate-limit.fail-mode = closed`, a store outage never lifts a limit.
  - Attempt limits (logins, codes) always answer 503 when they cannot count.
  - Lockouts survive a crash and a failover.
  - A request whose source cannot be determined is refused with 503 and logged as a deployment error.
  - Failed password attempts at one identifier, from any source, make each next one wait, doubling to `login-password.account-max-wait` (default `5m`). In exchange, anyone who knows an identifier can keep that account's password login waiting up to that long, again and again; passkey and federation logins are not held back.
- **Left to you:**
  - Setting the trusted proxies, so that each request's source is the client's and not your proxy's.
  - Setting `rate-limit.fail-mode = open` only where an outage must not refuse requests: a request limit then lets requests through uncounted while the store cannot count (attempt limits still answer 503). Every start warns `rate-limit.fail_open`.

## Upstream identity providers

- **Guaranteed:** an upstream login proves only the amr values its IdP's `upstream-amr` maps; nothing is mapped by default.
- **Exchanged id_tokens (`exchange-id-tokens`):** only a public client must prove a holder key (DPoP, the key's digest as the id_token's `nonce`); a confidential client exchanges an id_token by its own authentication alone. A leaked id_token can be exchanged once, within `max-age` (default `10m`), by a confidential client allowed for that app's id_tokens.
- **id_tokens as JWT bearer assertions (`jwt-bearer-id-tokens`, opt-in):** the same checks, record and holder rule as the exchange, for the issuers `jwt-bearer.delegated-issuers` names; their audience is the app, so this is not RFC 7523 §3. A public client with `sections.jwt-bearer.accept-unbound` takes an id_token naming no key without a proof: a leaked one can be used once, before its owner, while it is still taken (up to `max-age` and `clock-skew` past its `iat`, and before its `exp`), for a token bound to no key. Each such client is logged at boot, and each assertion so taken.
- **Trusted issuers of JWT bearer assertions (`jwt-bearer`):** an issuer whose every signer becomes a subject (`as-is`, its keys written or a key set) makes a token for any `sub` it signs, so a key several organisations share signs for all of them. Such an entry boots only with `conditions` its assertions' verified claims must meet, checked after the signature and before the `jti` is used up, or with `accept-any-subject = true`, warned at each boot. A `ceiling` narrows its tokens within the client's allowance.
- **ID-JAGs (`jwt-bearer`, an entry's `profile = "id-jag"`, opt-in, preview):** an ID-JAG is taken by its issuer's profile entry alone; every other way an assertion goes refuses one by its header's type before anything is verified, so none is taken by rules that would not hold its client or scope. Each is presented by the confidential client its `client_id` names, its scope and resources a ceiling beside its issuer's and the client's allowance, checked again before its `jti` is used up, and its `cnf` key proved by DPoP alone, whose proofs the endpoint checks before the grant runs. Its audience is this server's issuer alone. The metadata names the profile, never the issuers taking it.
- **A JWT bearer grant naming no client (`jwt-bearer`, an entry's `client`, opt-in):** the assertion is the request's only credential, for the one registered client with no credentials its entry names. Its entry boots only with `conditions`, with its subjects bound by a link or a key's thumbprint, or with its keys contributed by a module that answers each signer's own keys alone (`perSigner: true`, as `signer-keys-http` declares): `accept-any-subject` cannot stand in. The entry and its client are bound both ways, so no other client takes its assertions and it takes no other's, and a request naming no client is answered alike for whatever fails before its subject is taken.
- **An upstream's UserInfo (`idp-oidc`, `read-userinfo`, opt-in):** read once a login's id_token holds, with its access token as a Bearer credential, over https alone whatever `outbound` takes for the IdP. It only completes the profile the id_token leaves out (`email`, `name`, `picture`); it never names the user, who is found by the IdP and the id_token's `sub` alone, and never says how or when they logged in. An answer naming another `sub` refuses the login and none of its values is used.
- **An IdP name's issuer:** a link matches by the IdP's name and the upstream subject, never by the issuer (`users`), so a name stands for one issuer across starts. What it stands for follows where its subjects are read: a GitHub IdP off GitHub's own `api`, or a Google or Apple IdP off its own `jwks-uri`, declares that endpoint's URL, as the URL parser writes it with no trailing slash, whatever issuer its answers are compared with; at its own endpoint, however spelled, it declares its issuer. Any other type declares the `subjectsFrom` its upstream says ([outside modules](outside-modules.md#say-where-an-idp-types-subjects-are-read)), else its issuer. A name that more than one module declares, as `jwt-bearer-users` and `exchange-id-tokens` do beside `federation`, is refused at that boot where they differ, nothing kept being needed. The first start with a name that no module refuses keeps that value in the link store, a ledger composed or not; a later start declaring another for it is refused unless `users.issuer-moved` states that move, and a store that cannot answer refuses boot. This does not hold for an `idp-oidc` IdP with `discovery = false`, which declares its `issuer` alone, so another `jwks-uri` under the same issuer goes unseen; nor for a linked JWT bearer issuer, which declares its `issuer` alone too, so another key source under the same issuer, whether keys written, a key set or `signer-keys-http`, goes unseen; nor for a move back to GitHub's own `api` with `issuer` written as the value kept, which declares that same value, so it needs no stated move though its subjects are now read from GitHub; nor for a link store emptied together with a move, where nothing is left to compare with and the next start keeps what it declares. A federation grant's refresh is asked only of the issuer the grant was connected at; `federation-tokens`' refresh is bounded by its session.
- **Left to you:**
  - Mapping an upstream value to a local amr in `federation.idps.<name>.upstream-amr` (to `mfa`, say) trusts that IdP's claim for the amr, and for any acr it meets (such as `urn:o3co:acr:mfa`); a login whose amr holds `mfa` passes the local second factor unasked. Map only what you trust the IdP to have checked.
  - Setting an OpenID Connect or Google IdP's `accept-missing-iss` only for one that never sends `iss`: its callbacks are then taken without their issuer checked (RFC 9207), and each start warns `idp-oidc.iss_not_required` or `idp-google.iss_not_required`.
  - Setting a trusted issuer's `accept-any-subject`, or a public client's `sections.jwt-bearer.accept-unbound`, only where what the entries above say it takes is accepted: every start warns `jwt-bearer.any_subject` for such an issuer without `conditions`, and `jwt-bearer.accept_unbound` for such a client.
  - Giving a trusted issuer a `client` only as the grant naming no client above says: every start warns `jwt-bearer.clientless_issuer`, naming the entry.
  - Setting a trusted issuer's `accept-key-set-elsewhere` only for a host you trust as the issuer: its key set is then fetched from that host, over https still, and every start warns `jwt-bearer.key_set_elsewhere`.
  - Writing a trusted issuer's `keys` as public key PEMs: a key written as a certificate is taken for its key alone, nothing of the certificate checked (its validity, issuer or chain), so an expired certificate's key still verifies. Every start warns `jwt-bearer.certificate_key` at its place; deprecated, a later release refuses boot for it.
  - Giving a trusted issuer a `self-issued-prefix` only where every signer whose key a module contributes may be taken as that issuer: every start warns `jwt-bearer.self_issued_signers`, naming the entries.
  - Setting `federation-grants-connect.identity-check = none` only where a callback whose upstream account another user holds may connect: every start warns `federation-grants-connect.identity_unchecked`. At a reauthorization at another issuer than the grant holds, nothing then ties the account reached to the person.
  - Stating a move, or re-pointing a connection, only knowing it loses a grant's pin to its former account: under the default `identity-check = required` too, at a reauthorization an account at another issuer that no user holds can bind, by the grant's subject in their own browser and with consent, as at a first connect. Only an account another user holds is refused.
  - Setting a registered client's `sections.federation-tokens.receives` only for a client you trust with its sessions' upstream tokens: every start warns `federation-tokens.receives` with its id.
  - Setting `federation-grants.keep-on-subject-revocation` only where an established grant may outlive a subject's revocation that keeps delegations: every start warns `federation-grants.kept_on_subject_revocation`.
  - Stating a move in `users.issuer-moved` only where the same people hold the same subjects at the new issuer: an existing link then lets in whoever holds that subject there. Every assembly no module refuses applies it and warns `users.issuer_moved` while it is listed, naming the IdP, an entry that never starts, such as `reseal`, too.
  - An issuer changed under a name before this version cannot be detected: what is kept from the first start on is the issuer declared then. Check each name's issuer before that start.
  - On a store that does not keep what it holds across a restart (`store.accept-volatile`), a crash (`redis.durability = none`) or a failover (`redis.replication = none`), the kept issuer goes too, and a change then goes unseen; each start warns (`store.volatile_accepted`, `redis.durability_none`, `redis.replication_none`), naming `users-store.links` and `users-store.names`.

## Outbound requests

- **Guaranteed:**
  - No host is reached by name unless `outbound.allow` lists it or `outbound.allow-any-public` is set. `outbound.deny` is checked first.
  - A name is resolved once, every address it resolves to is checked, and the request connects only to a checked address. For plain http to a `host:port` in `outbound.plain-ipv4`, the name is resolved for IPv4 addresses alone: every one of those is checked, and IPv6 addresses are neither checked nor reached.
  - Loopback, link-local, the cloud metadata addresses, Azure's platform address (`168.63.129.16`) and other special-purpose addresses are never reached, but loopback ones over plain http at a `plain-loopback` or `plain-internal` pair the operator names.
  - Private addresses are reached only by URLs a module takes from your own configuration and names so (the packages [Reaching out](attack-surface.md#reaching-out) lists, each declaring it as `narrower` in its manifest), at hosts in `outbound.internal-hosts`, or over plain http at a `host:port` in `outbound.plain-internal`, where every address the name resolves to (every IPv4 one, for a pair in `outbound.plain-ipv4`) must be private or loopback. Each is reached only at that URL's origin: an endpoint an IdP's description names on another origin reaches public addresses only.
  - Redirects are refused, and only https is used, except plain http to a named `plain-loopback` or `plain-internal` pair, and signed material (whose signature is checked), fetched from its caller's named hosts.
  - The TLS connection to a host an outside party chose (`clients-cimd`'s metadata documents) is made in a helper process of its own, never in the app's, one at a time, and ended at the request's deadline at the latest: what such a host sends in a handshake does not hold the app's process. Where `outbound.revocation.hosts` is listed, the certificates the helper's TLS took of that host, 128 KiB at most, are read in the app's process to check their revocation, by `x509-path`, which bounds what it does for them.
  - Proxy environment variables are never read.
  - An IdP's authorization and end-of-session endpoints, where the browser goes and outbound never does, are https, or plain http only at a loopback name or, for an OpenID Connect IdP or a GitHub Enterprise, at the origin of an issuer or endpoint of your own configuration that `outbound.plain-internal` names; any other refuses boot. Plain http there carries the user's password and the IdP's cookies in the clear between the browser and the IdP, which the browser reaches by its own resolver, outside any mesh.
- **Left to you:**
  - With `outbound.proxy` set, the proxy resolves names and checks where they lead (every start warns `outbound.proxy_checks_addresses`). The proxy's own name is resolved by `outbound`, within the request's deadline.
  - Names resolve in helper processes that take none of the environment but the resolver's own variables, and answer addresses alone (`outbound.resolution = helper`, the default; `in-process` resolves them in the app's own process, and every start warns `outbound.resolution_in_process`). A helper is started only in the one form guard G26 lets through.
  - What goes to a `plain-internal` pair, passwords, tokens and credentials among it, is in the clear: name only peers on a network trusted against reading and changing it (each boot warns `outbound.plain_internal`).
  - A `plain-loopback` pair is reached at loopback addresses alone, so what goes to it stays on the host: name only a peer of your own there, such as a sidecar; what it sends on is yours. Every start warns `outbound.plain_loopback`, with their count.
  - Name a pair in `outbound.plain-ipv4` only where its IPv4 answers are the ones to reach, as ECS Service Connect's are: the name's IPv6 answers are not used. Every start warns `outbound.plain_ipv4`, with their count.
  - A certificate's revocation, at Redis's and the SMTP relay's TLS connections: each checks the chain and the name alone. Have the egress proxy or the platform check it, or accept that a revoked certificate is taken.
  - An outbound HTTPS peer's revocation: checked by CRL where `outbound.revocation.hosts` lists the hosts its CRLs are fetched from (none listed, nothing is checked, and every start warns `outbound.revocation_unchecked`). In 0.20 it warns of a peer revoked or unconfirmed and sends; from 0.22 it refuses both, unconfirmed only where `outbound.revocation.accept-unconfirmed` is not set. Unconfirmed: a private CA's CRL (fetched at public addresses alone), a CRL at https alone, a CA the platform's store gives only under `--use-openssl-ca`, a chain outside its path rules or whose every path runs through an intermediate the peer sent that the platform's store does not hold with an RSA exponent over 64 bits or a key neither RSA nor EC, or through an RSA signature shorter than its signer's modulus, a chain whose choice would check more than 28 signatures, or where the proxy refuses the fetch. With `outbound.proxy` set, the proxy must take a plain-http GET to those hosts, or list them in `outbound.direct-hosts` (a proxy that takes CONNECT alone answers `proxy-refused`). Confirmed is of the one path chosen, not of every path a peer could be validated by; and an older CRL not yet seen may be served until its next update. See the runbook's [Checking outbound peers' revocation](runbook.md#checking-outbound-peers-revocation).
  - Setting `clients-cimd.allow-any-host` only where a client's metadata document may come from any public host: every start warns `clients-cimd.any_host_allowed`. With it set, or with `allow` naming a domain outsiders can add names under, one outside host can fill `outbound`'s share for outside destinations (its lookups and its one TLS connection, each to its deadline), holding up other such clients' documents while it keeps sending requests. Nothing limits that share per destination.
  - Setting `outbound.allow-any-public` only where any public host may be reached by name: every start warns `outbound.any_public_host`. Naming `outbound.internal-hosts` only for hosts of your own: URLs of your configuration then reach private addresses there, and every start warns `outbound.internal_hosts`, with their count.
  - Network egress filtering is still expected.

## Storage

- **Guaranteed:**
  - Data that must never be lost is kept only where Redis is checked to keep it: no eviction, an append-only file written on every command, and, with replicas, every replica holding it before it counts. This does not hold where the operator states `redis.durability = none` or `redis.replication = none`, accepting that a crash or a failover can lose the latest writes.
  - An outage or an unknown outcome is unavailable, answered 503, and never read as "absent" or "allowed". A record a store answers as missing is read as truly missing (a subject never revoked, for one), because a failing store throws rather than answering, and the spaces kept without end are never evicted.
- **Left to you:**
  - Keeping a lagging replica from being promoted.
  - The replicas' own persistence.
  - Leaving the server's settings as they were at boot.
  - Setting `store.accept-volatile` only where losing what was used is accepted: the spaces needing durable or replicated storage boot on memory, and a restart forgets them. Every start that boots such spaces warns `store.volatile_accepted`, naming them.
  - Reaching a Redis off the host by a `rediss` URL: with a `redis` one in `redis.url`, what the store keeps and the password the URL carries go in the clear. Boot does not refuse it, and warns `redis.plaintext` at every start where the host is not loopback by its name. In production that is deprecated unless `redis.accept-plaintext` is set, and a later release refuses boot for it; set it only where the server offers no TLS.
  - Stating `redis.replication = none` only where there is no failover: a failover would lose the replicated spaces' writes, confirmed ones too, and every start warns `redis.replication_none`, naming those spaces.

### Data a store keeps that no subject reaches

A space that keeps a digest over an input including a random or per-request value holds no subject's data, even where the request it digests named the subject. The values: an authorize request's PKCE `code_challenge` (required, S256); a `jti` (required) with its issuer, client or key thumbprint. The digest is kept only for the replay or one-time window it guards, and nobody holding a subject's identifier can recompute it or match it to the subject. Such a space declares `subjectData: "none"`, and its card names its random input and points here.

## Audit

- **Guaranteed:**
  - Every event a receiver loses is counted per receiver, as the metric `auth_audit_events_lost_total`, and a warning names the receiver and the kind of failure, never the event.
  - At stop, deliveries under way are awaited until `kernel.stop-deadline`.
  - The `log` receiver writes attribute names, never their values.
- **Not guaranteed:** delivery. Audit is best effort (tier 1): a request is answered without waiting for its events to be delivered, and an event is lost past a receiver's `max-pending`, when its receiver fails, or when still under way at the stop deadline. An event the `log` receiver gave the log is lost, uncounted, where the sink has not written it out at the stop deadline, and so is the `kernel.stop_failed` line that says the stop ran late. `audit-http` never sends an event again.
- **Left to you:**
  - A collector that keeps up, and watching the lost-event count.
  - Setting `audit.receivers = none` only where no record of what happened is needed: events then go nowhere, and every boot warns so.

## Keys

- **Guaranteed:**
  - Signing keys and sealing keys are read from configuration only.
  - A previous signing key verifies only until its `expires-at`.
  - Stored secrets (TOTP secrets, the upstream tokens `federation-tokens` keeps, delegated credentials) are sealed by `seal`, with AES-256-GCM; a held login's upstream tokens too, where the default `upstream-handoff-seal` is composed.
- **Left to you:**
  - Rotating keys as the [runbook](runbook.md#rotating-the-signing-key) describes.
  - Writing `oidc.id-token-alg` other than `RS256`, with a signing key of that algorithm in `keys`. The metadata then lists no `RS256` (OpenID Connect Discovery 1.0 §3) unless `oidc.id-token-algorithms` does, and a relying party that registered no algorithm, and so expects `RS256`, gets ID tokens signed with yours; each start warns `oidc.id_token_alg_not_rs256`.
  - Listing in `oidc.id-token-algorithms` the algorithms clients may choose for their ID tokens: a client whose record comes from its own metadata document chooses among them too. A ring left out of the list signs no ID token.
  - Signing with EdDSA or ES256: elliptic curves under 384 bits are being withdrawn from signing, and each start warns `keys.signing_algorithm_deprecated` where `keys.signing` is of one. A ring of `keys.rings` of one is not warned of, whatever it signs.
  - Moving access tokens to a stronger algorithm with `tokens.access-token-alg`. Until the `expires-at` that `tokens.access-token-also-accepted` gives the old one, whoever can forge under it can still make access tokens, so keep it near; each start before it warns `tokens.access_token_also_accepted`.
  - The strength of a sealing of your own, contributed to `upstream-handoff`'s `handoffSealing` in place of `upstream-handoff-seal`.
  - Retiring a sealing key only after a `reseal` run that exited 0, as the [runbook](runbook.md#rotating-the-sealing-key) describes. A value a removed key still sealed becomes unavailable until the key is put back.
