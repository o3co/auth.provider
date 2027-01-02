# Operations runbook

How to run auth-provider 0.19: Redis, rotating keys, upgrading, and what to watch. The settings named here are listed in the [configuration reference](configuration.md).

## Contents

- [Before you deploy](#before-you-deploy)
- [Redis](#redis)
- [Rotating the signing key](#rotating-the-signing-key)
- [Moving off P-256 and Ed25519](#moving-off-p-256-and-ed25519)
- [Rotating the sealing key](#rotating-the-sealing-key)
- [Upgrading](#upgrading)
- [Revoking a user from the ledger](#revoking-a-user-from-the-ledger)
- [Ending tokens exchanged from another](#ending-tokens-exchanged-from-another)
- [Staff who sign in through an upstream IdP only](#staff-who-sign-in-through-an-upstream-idp-only)
- [Keeping the second-factor witness at the ledger](#keeping-the-second-factor-witness-at-the-ledger)
- [Second factors left without their claim](#second-factors-left-without-their-claim)
- [Passkey list entries 0.18 left](#passkey-list-entries-018-left)
- [Keeping the passkey witness at the ledger](#keeping-the-passkey-witness-at-the-ledger)
- [Filling the passkey witness's marks](#filling-the-passkey-witnesss-marks)
- [Passkey logins into a session](#passkey-logins-into-a-session)
- [Resetting a subject's passkeys](#resetting-a-subjects-passkeys)
- [Passkeys registered from a device](#passkeys-registered-from-a-device)
- [Checking outbound peers' revocation](#checking-outbound-peers-revocation)
- [Name resolution](#name-resolution)
- [The TLS connection to a metadata document's host](#the-tls-connection-to-a-metadata-documents-host)
- [Probes and alerts](#probes-and-alerts)
- [Stopping](#stopping)

## Before you deploy

The app relies on the deployment for these. Each is required, not advice. What each shape of deployment is guaranteed, and what is left to it, is in [Guarantees by deployment](deployment-guarantees.md).

1. **The proxy in front strips and sets forwarded headers.** It removes any `X-Forwarded-For`, forwarded scheme or client-certificate header a client sent, and sets its own. The app trusts them from `http.trusted-proxies` alone, so a proxy that passes a client's own lets the client choose its source address and certificate.
2. **Outbound through a proxy leaves address checks to the proxy.** With `outbound.proxy` set, the app checks a destination's name, and an address written in its URL, but never resolves a proxied name: the proxy must refuse private, loopback, link-local and metadata addresses itself, and Azure's platform address `168.63.129.16`. Boot warns of this.
3. **The proxy in front bounds slow requests and connections per client.** The app bounds a request's headers and the whole request (`http.headers-timeout`, `http.request-timeout`) and the connections it holds (`http.max-connections`), all clients together. Limit upload rate, header size and connections per client in front of it.
4. **Host clocks are synchronized (NTP).** Sessions, codes, tokens, lockouts, key expiry and a subject's revocation are judged on each host's clock, with nothing allowed for skew between hosts. A revocation is compared in whole seconds: what was made just before it on a host whose clock runs ahead of the revoking host's, such as a federation grant, can count as made after it and outlive it. Synchronized clocks still differ a little, so keep them as close as NTP allows.
5. **`rate-limit.fail-mode = open` lets requests through uncounted while the store is down.** Keep the default `closed` unless an outage must not refuse requests.
6. **`signer-keys-http` asks the ledger once for every assertion.** Each JWT bearer assertion from its issuer is one `POST` to `keys-url`, made before the assertion's signature can be checked and never cached, so a revoked device stops at once. A self-issued signer (`jwt-bearer`'s `self-issued-prefix`) is asked as any other, under the configured `issuer`, its thumbprint as `subject` and its assertion's `kid`: the ledger answers its key under that `kid`. Only the token endpoint's requests per source (`token-endpoint.requests` per `window`) bound these calls: size the ledger for that rate, from every source together.
7. **RP-initiated logout by GET closes the session without asking** when it carries an `id_token_hint` issued within the last 24 hours, as the specification allows. A relying party, or a page that can make the browser follow its link, can log the user out.
8. **Give names an outside party chose a share where `clients-cimd` runs.** `outbound` resolves `outbound.max-lookups` names at once (four by default) and gives names an outside party chose (a client's metadata document) half of them, rounded down: with `max-lookups` at 1 they get none, and `clients-cimd` refuses boot, naming it. With `outbound.resolution = in-process`, lookups run on Node's threadpool and at most half of it resolves at once: keep `UV_THREADPOOL_SIZE` at 4 or more there.
9. **`jti-ledger-http` uses each assertion's `jti` up at the ledger, for every service that accepts the issuer's assertions.** Each JWT bearer assertion from its issuer is one `POST` to `consume-url`, bounded only by the token endpoint's requests per source, as `signer-keys-http`'s are. The ledger answers `204` to one of two consumes of a `jti` at once, keeps each record through a crash and a failover as long as any service using it up may still accept that assertion (past the `exp` it was sent by the slowest one's allowance and the hosts' clock differences; an hour past it covers the grant's own), and every service accepting those assertions uses them up in it. While it is out, that issuer's grant answers 503: never switch the issuer to the store to ride it out, which splits the record; switching either way follows [the migration guide's steps](migration.md#moving-an-issuer-between-the-store-and-a-ledger).
10. **A JWT bearer grant naming no client is checked before any client is authenticated.** Where an entry of `jwt-bearer.issuers` has a `client`, a request with no client credentials has its assertion's signature checked, its keys fetched again for an unknown `kid`, and a linked subject looked up, with nothing but the token endpoint's requests per source (`token-endpoint.requests` per `window`) before it. Where one sender's agents reach the server from a few addresses, raise that limit for them, and size the key set's host and the user ledger for that rate.
11. **An `oidc` IdP whose description cannot be read at boot is unavailable on its own; the provider boots.** Where outbound cannot fetch the issuer's description (unreachable, a timeout, any failure in outbound's own words) or the issuer answers 5xx or 429, boot goes on and warns `idp-oidc.description_unavailable` with the IdP and why. Until a read holds, that IdP's logins, the refresh of its upstream tokens, its delegations and the end of its session answer 503; everything else runs, and no readiness probe counts it. The description is read again only when a request needs it, at most once a minute, never on a timer: the first login after the issuer is back still answers 503, and the next goes through. A logout through that IdP meanwhile ends this provider's session but not the IdP's (`federation-tokens.end_session_failed`). A description that answers but does not hold (another issuer, an endpoint on a host not named, a 404) still refuses boot. Nothing needs setting. For an IdP whose description is not highly available, `discovery = false` with explicit endpoints (`authorization-endpoint`, `token-endpoint`, `jwks-uri`) avoids the wait.

## Redis

### What the server must be

The `redis` module checks the server once, at boot, and refuses to start when any of these does not hold:

- Redis 7.0 or later, answering as a primary. Cluster mode is refused, and so is a proxy that splits keys across nodes: a write across partitions runs as one script on the one server, over the slots of every partition it touches.
- `maxmemory-policy noeviction`, where any composed module keeps data that must never be evicted (sessions, the token denylist, lockouts, DPoP proof ids).
- `appendonly yes`, `appendfsync always` and `no-appendfsync-on-rewrite no` (Redis's default), where any composed module keeps data that must survive a crash: a rewrite that skips its fsyncs loses acknowledged writes in a crash. RDB snapshots are not enough.
- Where any composed module keeps data that must be replicated, or read only once confirmed, with `redis.replication = replicas`: `min-replicas-to-write` and `min-replicas-max-lag` of at least 1.
- Where any composed module keeps such data, with `redis.replication = none`: no replica connected.

The check reads the server's settings with `CONFIG GET`, and `ROLE` and `INFO` always.

### A managed Redis that refuses `CONFIG`

Where the server refuses `CONFIG GET` for good (`NOPERM`, or the command renamed or missing), or answers it empty, not showing the setting, declare its settings in `redis.server-settings` (`maxmemory-policy`, `appendonly`, `appendfsync`, `no-appendfsync-on-rewrite`, `min-replicas-to-write`, `min-replicas-max-lag`). The check then takes them as declared and judges them as it judges the ones it reads; a setting it needs and you left out refuses boot, naming it (`the server's CONFIG GET does not show it: declare <name> in redis.server-settings`). Every boot logs `redis.settings_declared` with the names taken from the declaration, since nothing confirmed them. Any other error, such as `BUSY` while a long script runs, refuses boot rather than taking the declaration; start again once the server answers.

Declare only what the server really has: a declaration is your statement, and the check cannot see past it. Where `CONFIG GET` does answer, a declared value that differs refuses boot.

A server that does not fsync every write cannot give the durable guarantee. Set `redis.durability = none` to state so and accept the loss: a crash then loses the latest writes, among them spent assertion and DPoP proof ids (a replay window) and lockout records. Every boot then logs `redis.durability_none` naming the durable spaces. Without it, boot is refused.

- Amazon ElastiCache: append-only files are not available, so declare `appendonly no` and set `durability = none` where a durable space is composed.
- Other managed services: check in each service's documentation which of these settings you can set and what they hold before declaring them.

Connect with `rediss://` for TLS. The password goes in the URL. The URL is never logged, and a refusal never quotes it.

### Managed Redis/Valkey with replicas

A managed, non-cluster Redis or Valkey with replicas and automatic failover serves `redis.replication = replicas` when three things hold.

**Set these in the service's own configuration**, then declare the same values in `redis.server-settings` where it refuses `CONFIG`:

- `min-replicas-to-write` of 1 or more, and `min-replicas-max-lag` of 1 or more, so a primary cut off from its replicas stops taking writes;
- `maxmemory-policy noeviction`;
- for the durable spaces, `appendonly yes`, `appendfsync always` and `no-appendfsync-on-rewrite no`, or `redis.durability = none` where the service offers neither (see [A managed Redis that refuses `CONFIG`](#a-managed-redis-that-refuses-config)).

Where the service keeps these in a parameter group whose defaults are 0 or another policy, make a group of your own with these values: declaring them while the server holds the defaults is a statement the check cannot see past.

**Allow these commands and keys**: `EVAL`; the commands its scripts call (`TIME`, `INFO server` and `INFO replication`, `EXISTS`, `GET`, `HGET`, `HMGET`, `PTTL`, `PEXPIRETIME`, `SET`, `INCR`, `HSET`, `HINCRBY`, `PEXPIRE`, `PEXPIREAT`, `DEL`); `SCAN`; `ROLE` and `INFO`; `PING`, which the readiness probe sends on both connections; and the keys under `redis.prefix`. Where `redis.replication` is set, a write is confirmed by a round of `ROLE`, `INFO server` and a `SET` of `<prefix>:#confirm`, and with `replicas` a `WAIT`, so allow that key and `WAIT` too. Boot sends each of these once, a script's on keys of the store's own (`<prefix>:{#check}:…`) that it then removes (where the service refuses both `PEXPIRE` and `DEL`, they stay until you remove them), and is refused naming a command or the keys the service refuses; the readiness probe sends them again, so one refused later answers `/readyz` 503 and logs `redis.settings_unmet` naming it. Boot's check does not send `PING`: refused, it keeps `/readyz` at 503 from the first probe, with no `redis.settings_unmet`. A replica that is missing or lags shows as 503s on replicated writes, as [Choosing `replication`](#choosing-replication) says, and once fewer replicas are good than `min-replicas-to-write`, as `/readyz` 503 with `redis.settings_unmet`: a write refused for want of replicas leaves a command unjudged, and boot goes on.

**One server, and scripts it runs.** Boot also checks, once and on every probe, that where `redis.replication` is set the confirming connection reaches the same server as the operations (by its run id; a server that changes while it is asked, as in a failover, refuses nothing), and runs two of the store's scripts, `read` and `batchAcross` (a write across partitions), on keys of its own, naming the one the server fails. Where `redis.replication` is set, a URL whose name a DNS record or a load balancer resolves to more than one server refuses boot when the two connections land on different servers, as does a service whose Lua lacks what the scripts use (`cjson`); both showed only as 503s on writes before. Point `redis.url` at one endpoint that resolves to the primary.

**Know what the service's failover keeps.** A write to a replicated space is confirmed only once every replica `ROLE` shows has it, and a primary that sees no replica confirms nothing. So a confirmed write is on every replica that was connected when it was confirmed, and survives the service promoting any of them. It can be lost only where the service promotes a replica that had already dropped out of replication (one `ROLE` no longer showed), as it then holds nothing confirmed since. On a managed service you cannot keep such a replica from promotion yourself: check how the service picks the replica to promote, and prefer one that promotes the most up-to-date. A request that reaches the new primary in the middle of a failover answers 503 rather than an answer the new server did not compute, and versions never repeat across the failover.

### Choosing `replication`

- `replicas`: writes that must survive a failover wait until every replica has them. While no replica is seen, or replicas lag, those writes are unavailable and the requests that need them answer 503. The system denies rather than allows. Once fewer replicas are good than the server's `min-replicas-to-write`, which then refuses every write, `/readyz` answers 503 too, logging `redis.settings_unmet`, so an instance on a primary cut off from its replicas leaves the load balancer; boot is not refused for it. With an IdP name declared, boot needs a confirmed read of the link store too, so a replica outage refuses a restart.
- `none`: you state there is no failover. A failover then loses even confirmed writes, and a replica seen at boot or at runtime is refused or unavailable.

Keeping a detached or lagging replica from being promoted is the operator's job, and so are the replicas' own disk settings. A `CONFIG SET` after boot that takes away what boot checked shows within about a second: `/readyz` answers 503, warning `redis.settings_unmet`, until it holds again. A primary demoted after boot, with `redis.replication` set, answers the probe's confirming `SET` with `READONLY`: `/readyz` answers 503 and the probe's failure is logged as `kernel.probe_failed` (`ReplyError`), not as `redis.settings_unmet`.

### Outages

Nothing is queued or retried. A dropped connection fails at once, and the request that needed Redis answers 503 with `Cache-Control: no-store`; nothing ends the process. `/readyz` answers 503 while the `redis` probe fails, and the gauge `auth_dependency_up{dependency="redis"}` shows which dependency is down. Each run of the probe sends a `PING` on both connections, and at most once a second, counted from its start, it repeats what boot checked of the server (a write of the confirmation key with `redis.replication`, the check scripts, `ROLE`, `INFO` and `CONFIG GET`); a run within that second reads its answer. `/readyz` and `/metrics` are for the orchestrator: do not expose them publicly.

When an outage hits a login whose subject already holds as many sessions as the listing keeps, the sessions the login pushed out cannot be closed through their participants. Each is listed again for what it has left; one that cannot be, or that taking one back pushes out, is ended in its record without its participants. Access tokens issued in such a session stay valid until they expire (`tokens.access-token-lifetime`), and its relying parties get no logout notice, not even from a later revocation. Watch `session-lifecycle.listing_ended` and `session-lifecycle.listing_put_back_failed` (counts). To end those tokens at once, revoke the subject: that ends them only where `subject-tokens` is composed (`tokens.subject-check` is not `none`).

Rate limits fail closed by default (`rate-limit.fail-mode = closed`), so an outage never lifts a limit. Attempt limits, such as login attempts, always answer 503 while they cannot count.

### Many instances

Each instance walks every federation grant kept every `federation-grants.sweep-interval` (default `1h`), erasing the credentials of grants past their end or ended by their subject's revocation that no request reads. A pass reads every grant record kept (each once connected lives its lifetime and `federation-grants.retention` more, or that retention past its revocation, 30 days by default; one never connected, its connection time and as long again at most) and, for each grant holding credentials, the subject's revocation boundary once or twice; every instance makes its own passes. Lengthen the interval where there are many grants or many instances.

Give every instance the same configuration, and keep their clocks in step: what that covers is in [Guarantees by deployment](deployment-guarantees.md#several-instances). Set `kernel.deployment = multi` when more than one instance runs. Which modules boot then refuses is [promise 5 of the security model](security-model.md#promises-across-modules); read it for your own modules. A pattern created with an in-memory store says in its README that it runs as one instance.

#### Changing a shard count

Four stores keep work for their sweeps in shards: code-grant-store's `void-shards`, session-store's `closing-shards`, rp-logout-store's `notice-shards` and session-tokens-store's `pending-shards`. A job's shard is found from the count, and a sweep walks only the shards the count names. So a count changed while jobs are kept loses them: lowered, the jobs in the shards past the new count are never walked again (a session's close its participants never hear of, a logout notice never sent, a code's tokens never revoked); raised, a job is looked for in another shard, and handled again at every sweep. While users are served the stores keep receiving work, so changing a count takes a short stop. Changing a `*-per-shard` limit needs none: it limits only what a shard takes in.

1. **Stop user traffic** to every instance, at the load balancer. Keep the instances running: their sweeps go on with the kept work.
2. **Let the sweeps finish the kept work.** Wait two of the longest sweep interval among `code-grant.sweep-interval`, `session-lifecycle.sweep-interval`, `rp-logout.sweep-interval` and `session-tokens.sweep-interval` (two minutes with the defaults), or longer where one sweep over a store's shards (1024 by default) takes longer than its interval: a job kept while a sweep runs may land in a shard that sweep has passed, and the next whole sweep finds it. Work that keeps failing stays and is retried: a session's close after half its age, at most an hour; a notice until its logout token expires. If `session-lifecycle.closing_pending` (a close put off after its participants failed), `session-lifecycle.sweep_failed`, `code-grant.void_retry_failed`, `rp-logout.notices_kept` or `session-tokens.revoke_retry_failed` was logged in the last hour, wait until an hour passes without them, or accept that the work they count is lost by the change.
3. **Change the count on every instance at once**: stop them all, set the new count, start them all. Never run instances with two counts together: one keeps adding to shards the other no longer walks.
4. **Resume user traffic.**

Nothing checks a count against the one the kept work was written with: a count changed without these steps loses the work silently.

## Rotating the signing key

Tokens name the key that signed them (`kid`). An instance verifies a token by the key it names and publishes the public keys as its key set (the `jwks_uri` its metadata names), which verifiers may cache for `keys.jwks-cache` (300 seconds by default).

`keys.signing` signs, `keys.next` is published but never signs, and each `keys.previous` entry is published until its `expires-at`. The ring is read at boot, so every step ends with restarting every instance.

1. **Publish the new key.** Write the new key in `keys.next`, then restart every instance. Tokens are still signed with the current key.
2. **Wait for caches.** Wait at least `keys.jwks-cache` (300 seconds by default) after the last instance restarted, so every verifier that cached the key set has the new key.
3. **Sign with the new key.**
   - Move the new key from `keys.next` to `keys.signing`.
   - Where the new key's `alg` is another, set `oidc.id-token-alg` to it in the same change, and any registered client's `sections.oidc.id-token-alg` that names the old one: an instance whose signing key does not sign with `oidc.id-token-alg` refuses to boot. Until then each start warns `oidc.next_key_alg_differs`. A client read from a metadata document that names the old one in `id_token_signed_response_alg` is refused from the promotion on, at each request, until its relying party changes the document: neither the boot nor the warning shows it, so tell those relying parties first.
   - Move the old key to `keys.previous`, with an `expires-at` later than now plus the longest token lifetime. The access-token lifetime is 3600 seconds by default; count refresh and ID tokens if they are verified by this key, and `rp-logout.hint-max-age` (a day by default) for an ID token sent as a logout's `id_token_hint`, which is refused once its key is gone.
   - Restart every instance. During a rolling restart, the instances not yet restarted already publish and verify the new key, because of step 1.
4. **Retire the old key.** After its `expires-at`, remove it from `keys.previous` at the next restart. Tokens it signed are refused with `kid_expired` from its `expires-at`, and with `kid_unknown` once it is removed.

An HS256 secret is not published and has no `previous` or `next` form: changing it refuses every token signed with the old secret at once. Where policy-verifier checks the same tokens with the same secret, set `keys.signing.secret-encoding = utf8`: the verifier takes the text's own bytes.

None of these steps needs a new image. Keep the ring in a HOCON file of its own, outside the image (a mounted secret, say), and name it first in `APP_CONFIG`, which lists files comma-separated with the first winning: `APP_CONFIG=/run/secrets/keys.conf,config/application.conf`. An array is replaced from one file to the next, never added to, so that file holds the whole `keys.previous` list, and `seal.previous` too where it holds the sealing ring. A single value can also come from the environment where the file writes `${VAR}`, as `public-key = ${NEXT_PUBLIC_KEY}`; a PEM spans several lines, so its variable must carry them, which an env file read one line per variable does not.

## Moving off P-256 and Ed25519

`ES256` (P-256) and `EdDSA` (Ed25519) are being withdrawn from signing: NIST has no new signature made with a curve under 384 bits after 2027. While `keys.signing` is of one, each start warns `keys.signing_algorithm_deprecated`.

Choose what to move to:

- **`RS256`, or `ES384`**, where your resource servers and relying parties verify nothing newer. Neither withstands a quantum computer; both are deprecated after 2028.
- **`ML-DSA-65`** (RFC 9964), post-quantum, where they verify it. Its tokens are long: about 5 KB. Check the header limits of every proxy and server they pass first. Prefer `ML-DSA-44` for DPoP proofs, as a proof carries its key too, and name it in `dpop.algorithms`, which leaves it out by default.

Where everyone who verifies your tokens takes the new algorithm at once, and neither `tokens.access-token-alg` nor `oidc.id-token-algorithms` is written, [rotate the signing key](#rotating-the-signing-key) and you are done. Otherwise move access tokens and ID tokens each on their own, with a second key ring. Do each step on every instance before the next.

First finish any rotation under way, so that `keys.next` and `keys.previous` hold no key of a third algorithm: once the settings below name two algorithms, access tokens and `id_token_hint`s under any other are refused.

**Access tokens:**

1. Add the ring as `keys.rings.<name>`, with its `alg` and a `signing` key. Nothing signs with it yet. Wait at least `keys.jwks-cache` after the last instance restarted, and make sure a verifier that keeps the key set longer has read it again.
2. Write `tokens.access-token-alg` as the algorithm in use now, and the new one in `tokens.access-token-also-accepted`, with an `expires-at` well after the next step ends on every instance.
3. Swap the two: the new algorithm in `access-token-alg`, the old one in `access-token-also-accepted`, with an `expires-at` later than the last instance's restart plus the longest an access token lives: `tokens.access-token-lifetime`, or `token-exchange.max-lifetime` where that is longer. A grant of your own module may give one up to a day.
4. Once that time has passed, remove the old entry. Until each entry's time, every start warns `tokens.access_token_also_accepted`.

**ID tokens:**

1. With the ring in place and its key in every verifier's cache, write `oidc.id-token-algorithms` with both algorithms. `oidc.id-token-alg` stays. The metadata now lists both.
2. Move each client by its `id-token-alg`, or have the relying party name the new one in `id_token_signed_response_alg` of its metadata document. Its logout tokens follow.
3. Then set `oidc.id-token-alg` to the new algorithm, for clients that name none.
4. Take the old algorithm out of the list once `rp-logout.hint-max-age` (a day by default) has passed since its last ID token. A hint under it is refused from then on, at the authorization endpoint too, which otherwise takes one of any age.

**In the end**, once `oidc.id-token-algorithms` no longer names the old algorithm and nothing is signed with it but logout's own requests and confirmations, make the new key the default ring's. In one change:

- Move the new key from its ring to `keys.signing` and remove the ring, as no two rings may sign with one algorithm. The settings that name the new algorithm stay: `keys.signing` now signs with it.
- Move the old key to `keys.previous`, with an `expires-at` later than its last token's end, and at least `rp-logout.confirm-within` (five minutes by default) after the last instance restarted. An entry of `access-token-also-accepted` that names it goes no later than the key does: boot is refused on an algorithm no key has.

While instances differ during that change, one not yet restarted refuses a logout request or confirmation signed by one that is: the user may be asked again, or not be sent back to the relying party. Make the change at a quiet hour.

## Rotating the sealing key

`seal` encrypts stored secrets with AES-256-GCM under a key ring: `seal.current` seals new values; `seal.next` opens but never seals; `seal.previous` keys only open. Each sealed value names the key that sealed it.

The ring can be kept in a file of its own outside the image, as [the signing key's](#rotating-the-signing-key) can.

1. **Add the new key as `next`** and restart every instance.
2. **Make sure every instance runs with it** before going on: each now opens values the new key seals, before any instance seals with it.
3. **Move it up.** Make it `current`, put the old `current` first in `previous`, and restart every instance. New values are sealed with the new key. A value read and written anyway (a renewed upstream token, a proved MFA factor) is sealed again with it as it is written.
4. **Make sure every instance runs with the new `current`** before going on: an instance still sealing with the old key writes values a walk started meanwhile would miss.
5. **Seal the rest again.** Run `pnpm run reseal` in the app, with its configuration. It builds the app without serving anything. Like any entry that assembles, the backfills among them, it keeps each IdP name's issuer and applies `users.issuer-moved`, and refuses where the link store cannot answer: keep that setting out of the run's configuration until the rollout, with the issuer kept still declared. It walks every holder of long-lived sealed values (`federation-tokens`, `federation-grants`, `mfa`), seals again what a `previous` key sealed, and prints each holder's counts, never an id or a value. Running it while traffic flows is safe: each value is written only over what was read. Run it until it exits 0, which it does only when no holder failed, nothing was sealed again and nothing is left; it then prints `previous keys may be retired`. It exits 1 when a holder failed, and 3 when it sealed values again: run it again either way, as a walk across a failover or restart can miss a value, which the next run then seals.
   - On 2, do not go on: a value sealed with a key no longer in the ring remains, left by an earlier rotation (or damaged). Put back the key you retired last as `previous`, restart every instance, and run `reseal` again until it exits 0.
6. **Retire the old key** only after a `reseal` run that exited 0. Wait out short-lived values first: transactions and held logins sealed with the old key end within an hour (the longest `transaction-lifetime`). Then remove it from `previous` and restart every instance. A value it still sealed becomes unavailable (503, not refused), and putting the key back opens it again.

Only a value a `previous` key sealed is sealed again; one `next` sealed is newer than `current` and is left as it is, so values never move back while a rollout is under way.

## Upgrading

> **Where a release changes the session record, a rolling upgrade under `kernel.deployment = multi` makes sessions unavailable while old and new instances run together.** An instance cannot read a session record that a newer instance wrote: it lets nobody in on it and answers a login or logout on that cookie with 503. The cookie stays, and the session works again once every instance runs the new version. Upgrade all instances together, or expect 503s on session routes until the rollout ends. 0.19 does not change the session record.

- Stored records keep their names within a version. A new version that changes a record's shape reads the one before it (N−1) as well as its own, never older ones ([design.md's Decisions](design.md#decisions)).
- Changing `redis.prefix` starts from empty state: every key, sessions, refresh tokens, the denylist, lockouts and MFA factors included, lives under the prefix.
- `create-auth-provider` never writes into a non-empty directory. To add a feature to an existing app, generate again (`create-auth-provider <target> --add <feature>`) and carry your configuration over.
- A boot that refuses exits with status 78 and prints each refusal on stderr, by setting path and never by value. Fix every refusal it lists; they are reported together.
- **There is no going back to a release before 0.19 once a deployment that composes `code-grant` runs 0.19** ([U-0.19-58](migration.md#u-0.19-58)).
- **From 0.18, upgrade every instance before looking for second factors left without their claim.** A 0.18 instance writes a WebAuthn second factor and its claim apart, so while one runs, or a request it took is still under way, it can leave a factor without its claim. Look once none is left: see [Second factors left without their claim](#second-factors-left-without-their-claim).

## Revoking a user from the ledger

When the outside user ledger suspends a user, its answers stop new logins and grants, but sessions already open and tokens already issued go on. To stop those too, compose `subject-revocation-http` and have the ledger call it. To offboard a user, remove them from the ledger first, then call it: a revocation ends what exists, a removal stops what would start. A `jwt-bearer` issuer with `as-is` asks the ledger nothing, so neither stops an assertion it makes after the revocation: that ends when the issuer stops signing for the subject ([the security model](security-model.md#promises-across-modules)).

**Setting it up.**

- The provider must sit behind a proxy it trusts (`http.trusted-proxies`), which ends TLS. Without one, boot is refused: no request can be told as https. The network between that proxy and the provider must be your own.
- Make the credential random, at least 32 bytes (for example `openssl rand -base64 32`), and set it as `subject-revocation-http.credential`. The ledger sends it as `Authorization: Bearer`.
- List the ledger's addresses in `subject-revocation-http.sources` (IP addresses or CIDR blocks). Addresses of your trusted proxies there are never matched: a request's source is told past them.
- Throttle floods at the proxy. Bodies the provider cannot read (`400`, `413`, `415`) are answered before any count.
- Compose an audit receiver that keeps what it is given, such as `audit-http`, to keep each revocation's result and source. Events a receiver does not take are counted in `auth_audit_events_lost_total`.

**Calling it.** `POST /ledger/subject-revocations` with `{"subject": "...", "delegations": "end"}` (`keep` leaves delegations to `federation-grants.keep-on-subject-revocation`).

- `200 {"complete": true}`: recorded, and every follower finished.
- `503` with `state: "incomplete"`: recorded (everything that reads the revocation now refuses), but a follower did not finish. `state: "unknown"`: whether it was recorded is not known. No `state`: the rate limits could not count. Resend after `Retry-After` in every case until `200`; recording again is safe.
- `429`: wait as `Retry-After` says. `401`, `403`, `400`: fix the call; resending the same will not help.

**Reinstating a user.** A resend that arrives after reinstatement revokes again and closes the new sessions. Cancel the ledger's pending resends before reinstating.

**Rotating the credential.** Put the old value in `previous-credential` and the new one in `credential`, roll out, switch the ledger to the new one, then remove `previous-credential`.

**What it stops, and what it leaves.**

- Stopped: the subject's open sessions (and with them the session's refresh tokens, its access tokens, and the local copy of its upstream tokens; relying parties are sent logout notices), and from then on every refresh, device poll and second-factor step, and every JWT bearer grant, exchange and passkey login on an assertion, token or challenge made before it (one made after it passes while the ledger knows the user, which is why offboarding removes them first, and an `as-is` issuer's assertion passes until the issuer stops signing for the subject); access tokens too where `subject-tokens` is composed. With `delegations: "end"`, federation grants end.
- Left until they expire: access tokens not bound to a session where `tokens.subject-check = none`, tokens exchanged with the revoked subject as the actor (they answer to their own subject), JWTs a resource server checks itself, and tokens already handed to an upstream. A request already past its checks when the revocation is recorded may finish. These live out `tokens.access-token-lifetime`, an hour by default, or what a grant gave or token exchange's cap allows, which may be longer ([the security model](security-model.md#revocation-delays)): in front of a high-value resource server, set it to 5 to 15 minutes.
- Left in place: the subject's consent grants, one agreed during a takeover among them. A revocation ends what the subject holds, never the grant, so the next login is not asked again.
- Every subject revoked keeps its record with no end, so the records grow with the subjects you revoke. With `mfa-revocation`, each revocation also writes the subject's factor list in `mfa`'s store, empty for a subject who never enrolled, so that store grows with them too.
- With second factors composed, `mfa-revocation` makes a revocation complete only once no enrollment begun before it can bind; an app composed by hand must compose it, as `combinations` does.
- Likewise `mfa-entry` holds sessions to second factors; `mfa` refuses to boot without it, whatever the mode, so an app composed by hand must compose it.

## Ending tokens exchanged from another

A token issued by token exchange answers to its subject: it ends when its subject's refresh family is revoked, its session closes or falls short, or its subject is revoked. It does not end when:

- the subject token it came from is revoked by id (`POST /oauth/revoke`, by the client it was issued to);
- the actor's session closes, or the actor token expires.

Until then, it lives to its own end: never past the subject token's expiry, at most `token-exchange.max-lifetime` where set (optional, `2s` to `1d`), else `tokens.access-token-lifetime` (default `1h`). Introspection answers it active meanwhile.

**Finding them.** The audit cannot list the tokens exchanged from one: `token.issued` names no parent or child token, subject, session or family.

**Ending them now.** Revoke their subject (`POST /ledger/subject-revocations`, with `subject-revocation-http` composed: [Revoking a user from the ledger](#revoking-a-user-from-the-ledger)): its boundary ends every token for it, exchanged ones included, and closes its sessions. Without it, the levers are the session, the family, or waiting out the lifetime. Ending a session or a refresh family reaches the tokens exchanged under it too, where you know which one from elsewhere.

**Keeping the window short.** Set `token-exchange.max-lifetime` below `tokens.access-token-lifetime` where an exchanged token reaches an API of high value.

## Staff who sign in through an upstream IdP only

Where staff sign in through an upstream IdP alone, such as a company's Microsoft Entra ID, provision them in the user ledger, not by linking:

- Set `users-http.upstream-url`. The ledger looks a user up by upstream identity (`{"idp", "subject"}`), and its answer is the last word: the provider reads and writes no link of its own (`users`' card). Without `upstream-url`, the provider keeps the links itself, and the ledger does not see them.
- Give such a user no password in the ledger: its password call answers `404` with `{"error":"not_found"}` for them, and no temporary password is issued. There is no link to make, and no password to retire later.
- Map the IdP's word for its own MFA into `federation.idps.<name>.upstream-amr`. A login whose amr holds `mfa` passes the second-factor gate unasked (`mfa-flows`' card), so it meets `mfa.mode = required` without a local factor. A login the IdP says no `mfa` of is held at binding a first factor, as any login without one. Changing credentials, such as binding a factor, also needs the IdP to say when the user signed in (`auth_time`; `mfa-entry`'s card).
- The ledger must know, before the first sign-in, the subject the provider reads for the user at that IdP: the ID token's `sub` (`upstream-client`'s ID token reader). Until it does, the lookup answers that the ledger knows no such user, and the sign-in is refused `unknown_user`.

**Microsoft Entra ID.** Entra's `sub` is pairwise, one value per app registration, and is not the user's directory object ID (`oid`), so a staff member cannot be provisioned from their `oid` before their first sign-in. This rests on Microsoft's description of the ID token's claims; it was not run against Entra here. Provision a staff member where the ledger can know the provider's `sub`:

- the ledger reads the `sub` through the same app registration as the provider, or
- an administrator ties the `sub` the ledger receives at the first sign-in to the staff member, after checking who they are.

A user who signs in with a password and links an upstream identity instead goes through `federation-link`: under `mfa.mode = required`, a user signed in with a password alone binds a counting factor first (its card).

## Keeping the second-factor witness at the ledger

Compose `mfa-witness-http` to have the outside user ledger remember which subjects hold a second factor, apart from the provider's own records: losing those records then never reads as a subject that never enrolled one. The provider asks the ledger whenever a subject holding no counting factor logs in, starts a first enrollment or changes their credentials, so the ledger's answers gate those steps for those subjects. A login whose amr already holds `mfa` (a passkey that verified the user, or an upstream's login mapped to `mfa`) is asked no second factor, so the ledger is not asked for it. `mfa-witnessing` keeps the marks in line with the factors; `combinations` composes it with the two, and an app composed by hand must compose it too.

**Setting it up.**

- Serve `read-url`, `enroll-url` and `clear-url` on one origin, over https (or plain http at a `host:port` named in `outbound.plain-loopback`, at loopback, or in `outbound.plain-internal`, at private addresses on a network you trust). Boot is refused on URLs at two origins. Allow the host in `outbound.allow`; over https, list it in `outbound.internal-hosts` too when it has a private address. A `plain-internal` pair needs no `internal-hosts` entry.
- Make the credential random, at least 32 bytes (for example `openssl rand -base64 32`), and set it as `mfa-witness-http.credential`. The provider sends it as `Authorization: Bearer` on every call.
- Serve `withdraw-url` on that origin too, and set it as `mfa-witness-http.withdraw-url`, once the ledger does what the withdraw needs (below). It must not be the same as `clear-url`: boot is refused if it is. Without it, the provider removes its own mark by clear, and each boot warns `mfa-witness-http.withdraw_missing`.

**What the ledger must do.** The provider cannot check any of this; it is yours to keep.

- `POST read-url` with `{"subject"}`: answer `200 {"enrolled": true, "token": "…"}` where the subject carries the mark, with the token the mark is set to exactly as enroll sent it, and `200 {"enrolled": false}` where it carries none. Where `withdraw-url` is set, a marked answer naming no token (a string not empty) is unavailable, never read as unmarked; without it, the provider reads `enrolled` alone.
- `POST enroll-url` with `{"subject", "token", "deadline"}`: set the subject's mark to `token` unless one is set, as one atomic step, and answer `200 {"owner": true|false}`, whether the mark is that token's. The same token sent again answers alike.
- `POST clear-url` with `{"subject", "deadline"}`: remove the mark and answer `204`. The provider asks it only without `withdraw-url`: when an operator resets a subject's second factors, and where a mark it set itself stands beside no counting factor (a reset took the factor while it marked).
- `POST withdraw-url` with `{"subject", "token", "deadline"}`: remove the mark only where it is that token's, leaving any other mark or none, and answer `204` once that is settled, whether or not a mark went. The same token sent again answers alike. The provider asks it where a mark it set itself stands beside no counting factor, and after a reset, with the token the reset read.
  - Compare and delete on the subject's own mark row, in one atomic step, as enroll sets it: for example `DELETE … WHERE subject = ? AND token = ?`. Compare the token exactly: no prefix, case folding or normalization.
  - Never compare the token in another table and then delete the mark, nor read the token and then delete unconditionally: an enroll between the two would lose its mark.
  - Answer `204` only once the delete, or the finding that the mark is another's, is durable. A database failure, an unknown outcome or a deadline passed is any other answer, which the provider reads as unavailable; it never falls back to clear.
- Per subject, the calls take effect one at a time, in the order they are answered. An answered write survives a crash or a failover, and no read answers older than the last answered write: no lagging replica or cache answers a read.
- Never carry out an enroll, a clear or a withdraw received after its `deadline` (epoch milliseconds on the provider's clock): the provider stopped waiting for it then. Keep the ledger's clock synchronized with the provider's hosts.
- Any other answer, `404` included, makes the call unavailable (`503`), never "not enrolled".

**The deadline.** It is the time a write is sent plus the time outbound waits for the call: `mfa-witness-http.timeout` (default `5s`), or `outbound.timeout` where that is shorter. The provider stops waiting at the deadline too.

**When the provider marks.** Once a binding has written a counting factor, the provider marks the subject where no mark is there, under a new token; between that write and the mark the factor stands unwitnessed. It then reads the factors again: where a reset took them meanwhile it removes the mark it set, and it never decides to remove a mark it did not set; only a reset does. With `withdraw-url`, it withdraws its own mark by its token, so another's mark is never taken. A binding that took that mark for its own, by enrolling or by reading it, is left with no mark until the provider reads the factors again and marks anew. Without `withdraw-url`, the ledger's clear removes whatever mark stands, so a binding's mark set just before that clear goes too, and stays gone where the store then loses that binding's factor before it reads again. Where the mark and the factors still differ after two marks, the binding answers unavailable though its factor is written, and the next binding fills the mark.

**Adding withdraw to a ledger already serving.** First have every server that answers `read-url` (every instance and replica) answer the token of every mark, the marks set before included; enroll already writes the token on the mark's row, so most ledgers add the field to the read answer. Then serve `withdraw-url` and check it does all the above: the compare and delete on the mark's own row, the exact token, durable answers read by no lagging replica, and the deadline and failure answers. The contract test `enrollmentWitnessContract` (`@mod/mfa-witness/testing`) can be pointed at the ledger through `mfa-witness-http`. Then set `mfa-witness-http.withdraw-url` on every instance, once every instance runs 0.19: a 0.18 instance does not know the key and refuses boot on a configuration that names it, so take it out again before rolling back to 0.18. Setting it before the read answers tokens makes every marked read unavailable, so resets, bindings, backfill and the logins of subjects holding no counting factor answer `503` until it does. While an instance without it, or of 0.18, still runs, as in a rolling upgrade, its clear may still take another's mark, a reset's included, until it and the requests it holds are gone.

<a id="when-a-reset-removes-the-mark"></a>**When a reset removes the mark.** With `withdraw-url`, a reset removes the factors, then reads the mark's token once, and reads again what stands for the subject. It withdraws that token's mark only where no factor of a counting kind is written and the store still holds the reset's own write; a factor written since keeps the mark, as it is a binding's after the reset. Where neither is sure (a factor written whose unique value is not claimed, or the subject's records lost or put back since the reset), it keeps the mark, records `mfa.enrollment_inconsistent` with `at: reset`, and the reset answers `stopped` at `factors`, with no `removed` though the factors went. A withdraw that cannot be sent is sent again with the same token, never reading again, so a late or repeated one never takes a binding's mark set meanwhile. After its withdraw the reset reads again and marks anew beside a factor standing, as a binding may have relied on the old mark meanwhile.

Two cases remain where a reset that stopped after its write, and went on after another reset and a new binding, still takes that binding's mark: the store put back to a copy taken after the stopped reset's write that lacks the binding's factor, and the store losing the subject's records and then moving the subject's fence back to the stopped reset's by revocations alone, with no reset between. The provider before withdraw took the mark there too. A binding that relied on the old mark can also be left without one where the reset stops, or the store loses that binding's factor, between its withdraw and its mark anew: the factor stands unwitnessed (below).

**Composing it where subjects already hold a factor.** A subject who enrolled before the witness was composed, and has bound nothing since, carries no mark: if its factor records are then lost, the subject reads as one who never enrolled, and under `mfa.mode = optional` logs in without a second factor. Once the witness is composed on every instance, run `pnpm run witness-backfill` in the app, with its configuration, giving it the subjects on standard input, one a line (for example `pnpm run witness-backfill < subjects.txt`). It builds the app without serving anything and marks each subject that holds a counting factor and carries no mark. It prints how many it marked, found marked already (`held`), found holding none (`none`), found holding a factor whose unique value is not claimed (`unclaimed`, left as they are: see below), found marked though holding none (`inconsistent`, left as they are: see below), answered with a word the script does not know (`unknown`) and could not settle (`failed`), never a subject. It exits 0 when none failed and none was unknown, else 1: run it again on the same list until it exits 0. A line longer than a subject may be (255 bytes) counts as `failed` on every run: fix the list. A failure that is not an outage stops the run at that subject, and the subjects after it are not read: counts that add up to fewer than the subjects given mean it stopped, and it stops at the same place on every run until the cause is mended. It exits 78 when the app's boot is refused. Standard error gets only fixed lines: how many refusals refused the boot (exit 78), that the boot failed or the run stopped on an unexpected error (exit 1), and that 0.17's variables are left set, naming none. None carries a subject, a configured value or an error's words: to read why, start the app with the same configuration.

**A mark left with no factor.** A reset that cleared the subject's factors but stopped before the ledger cleared the mark (the ledger unavailable), or factor records the provider lost, leaves the mark with no factor: that subject is refused as inconsistent until an operator resets its second factors, which clears the mark.

**A factor left with no mark.** A binding at the same time as a reset can be left with its factor and no mark (above). It logs in as before, but if the factor records are then lost, the subject reads as one who never enrolled, and under `mfa.mode = optional` logs in without a second factor. Only a later binding of the subject or a backfill marks it, and a backfill only while the factor is still in the store: once it is lost, the backfill finds none.

<a id="after-a-reset-answers-stopped"></a>**After a reset answers `stopped`** (`mfaReset.run`, at `sessions`, `factors`, `parts` or `lock`), or once `mfa.enrollment_inconsistent` is recorded with `at: reset`, the subject's state is not told by where the reset stopped: the mark may be gone, or left with no factor, or a factor may be left with no mark. Check and mend it:

1. Make sure the app's `src/witness-backfill.ts` is this release's (it counts `unclaimed` and `unknown`); one generated before reads `unclaimed` as nothing and exits 0.
2. Run the backfill for the subject. `marked`: a factor had no mark, and now has one. `held` or `none`: the mark and the factors agree. `unavailable` (`failed`): run it again once the ledger and the store answer.
3. `unclaimed`: a factor of a unique-valued kind is written and none is claimed. Do not reset at once: the subject proves that factor as before. Where a 0.18 instance still runs, run the backfill again once none is left; a binding it was still writing then answers `held` or `marked`. Once every instance runs 0.19, a factor that stays `unclaimed` holds no claim of its own on its value (left by 0.18, the claim lost, or another factor of the subject holding it): the check that keeps two factors from holding one value does not cover it. Mend it as [Second factors left without their claim](#second-factors-left-without-their-claim) says.
4. `inconsistent`: no factor of a counting kind is written and a mark stands. With no binding of the subject running meanwhile (stop or tell the user, as a reset removes a factor bound meanwhile too), reset the subject's second factors again: its own write is now the store's, so it withdraws the mark. Then run the backfill once more and check `none`; if it stays `inconsistent`, the store is not keeping its answers: mend it first.
5. At `parts`, the factors went and a part named in the `mfa.reset` event's `partsStopped` could not finish (its store unavailable): run the reset again for the same subject once that store answers. It finishes the parts (one already emptied answers none) and releases the lockout once every part is done; until then the lockout stands.

**While the ledger cannot answer.** Subjects holding no counting factor get `503` at login, when they start their first enrollment and when they change their credentials, until it answers; subjects holding one are let through without asking it.

## Second factors left without their claim

A WebAuthn second factor (`mfa-webauthn`) is kept with a claim on the pair of the subject's user handle and its credential id, which keeps the subject from binding one credential twice; 0.19 writes the factor and its claim in one write. Another subject may hold the same credential id under its own handle: that is no conflict. A factor 0.18 left without its claim (the store unavailable between its two writes), or one whose claim the store lost, stays usable: the user proves it and logs in as before. But it does not stand for the subject:

- The check that keeps the subject from binding the same credential twice does not cover it.
- Under `mfa.mode = required`, or with a second-factor witness, the subject cannot remove another factor that stands while this one is all that would be left: the removal is refused as the last.
- With a witness, the backfill counts the subject `unclaimed`, where no other counting factor of it stands, and leaves the mark as it is. A reset removes such a factor as it removes any other. Only with `withdraw-url` set and a mark on the subject does the reset then read what stands, as [When a reset removes the mark](#keeping-the-second-factor-witness-at-the-ledger) says: it answers `stopped` at `factors` (`unsure`) where the factors written since it are such factors alone, none of its counting factors standing (as a 0.18 instance still running may write one), or where the subject's records were lost or put back since the reset (the fence it reads is behind the reset's). Without `withdraw-url` the reset clears the mark without that read, and with no mark it reads nothing: a reset that answered does not show that no such factor is left.

Nothing mends it by itself, and no release adds the claim later. Mend it by a reset, once you know the factor holds no claim of its own:

1. Upgrade every instance to 0.19, and let the requests the 0.18 instances took finish.
2. Find the subjects: run `pnpm run unclaimed-factors` in the app, with its configuration, giving it every subject that may hold a WebAuthn second factor (from the user ledger, or every subject you know) on standard input, one a line (for example `pnpm run unclaimed-factors < subjects.txt > to-reset.txt`). It builds the app without serving anything and writes each subject given that holds a counting factor written without its claim, or with another's, one a line on standard output, as you gave it: a subject holding a sound factor beside one is named too, and it needs no witness. It reads only the subjects you give it, so a subject left out is not looked at. The counts (`named`, `clear`, `failed`) go to standard error. It exits 0 when none failed, else 1 (run it again on the same list until it exits 0), and 78 when the app's boot is refused. Beside the counts, standard error gets only fixed lines: how many refusals refused the boot (exit 78), that the boot failed or the run stopped on an unexpected error (exit 1), and that 0.17's variables are left set, naming none. None carries a subject, a configured value or an error's words: to read why, start the app with the same configuration. As with the witness backfill, a line longer than 255 bytes counts as `failed` on every run, and a failure that is not an outage stops the run there: counts that add up to fewer than the subjects given mean it stopped. **Its output names subjects**: keep it out of logs and shared storage, and delete it once the resets are done. It reads the store as it is: while a 0.18 instance still runs, a binding it is writing may be named, so run it once every instance runs 0.19. The script comes with an app generated with 0.19 that composes `mfa-reset`; for one generated before, generate the project again.
3. Tell the user that their security key will be removed and they will bind it again, then reset the subject's second factors as an operator (`mfaReset.run`; where it answers `stopped`, run it again for the same subject). The reset removes the factor (and, with a witness, the mark, as the reset's own write); the user binds the key again, and the new binding writes the factor and its claim in one write.

## Passkey list entries 0.18 left

0.18 wrote a passkey's record and the subject's list apart, and listed an id without checking the record. Where two registrations of one credential id met, a subject's list can be left naming an id whose record is another subject's. Such an entry:

- counts toward `passkeys.max-credentials` for that subject, and is not shown by `listed`, so the user does not see it;
- lets nobody in: an assertion checks the record's subject.

An operator's passkey reset frees such an entry: `passkeyReset.reset` (`passkey-reset`) empties the subject's list, the entry among them, and leaves the other subject's record as it is. It also ends every passkey of the subject's own, so the user registers again. What can be done:

1. Upgrade every host to 0.19, and let the requests the 0.18 hosts took finish.
2. Where the id is known, a removal naming it (`passkey-registration`'s `/remove`, from the subject's own session) takes the entry off and leaves the other subject's record as it is. The user does not see the entry to name it, and no tool lists such entries yet.
3. Where a user meets `passkeys.max-credentials` because of it, raising the limit (at most 100) gives them room to register; it frees nothing.
4. Where the entry must go and the id is not known, reset the subject's passkeys as an operator (above), and tell the user first that their passkeys will be removed.

Registering the same credential again does not free it: a registration's options exclude every id the subject's list names, this one included, so the authenticator holding it refuses to create it. Registering another credential leaves the entry as it is. `mfaReset.run` removes the subject's passkeys too, as a passkey reset does, where `mfa-reset-passkeys` (with `passkey-reset`) is composed; where it is not, it leaves them as they are.

## Keeping the passkey witness at the ledger

Compose `passkey-witness-http`, new in 0.19 and opt-in, to have the outside user ledger remember which subjects hold a passkey, apart from the passkey store: losing the store's records then never reads as a subject holding none. `login-passkey.password = refused-when-held` needs it ([Refusing passwords of passkey holders](#refusing-passwords-of-passkey-holders)). `passkey-witnessing` keeps the marks in line with the passkeys; `combinations` composes it with the two, and an app composed by hand must compose it too. A subject who registered a passkey before the witness was composed carries no mark until [the backfill](#filling-the-passkey-witnesss-marks) fills it.

**Setting it up.**

- Serve `read-url`, `enroll-url` and `withdraw-url` on one origin, over https (or plain http at a `host:port` named in `outbound.plain-loopback`, at loopback, or in `outbound.plain-internal`, at private addresses on a network you trust). All three are required. Boot is refused on URLs at two origins, and on a section that still names `clear-url`: this witness has no clear, and a mark goes only by its own token. Allow the host in `outbound.allow`; over https, list it in `outbound.internal-hosts` too when it has a private address. A `plain-internal` pair needs no `internal-hosts` entry.
- Make the credential random, at least 32 bytes (for example `openssl rand -base64 32`), and set it as `passkey-witness-http.credential`. The provider sends it as `Authorization: Bearer` on every call.

**What the ledger must do.** The provider cannot check any of this; it is yours to keep.

- `POST read-url` with `{"subject"}`: answer `200 {"enrolled": true, "token": "…"}` where the subject carries the mark, with the token the mark is set to exactly as enroll sent it, and `200 {"enrolled": false}` where it carries none. A marked answer naming no token (a string not empty) is unavailable, never read as unmarked.
- `POST enroll-url` with `{"subject", "token", "deadline"}`: set the subject's mark to `token` unless one is set, as one atomic step, and answer `200 {"owner": true|false}`, whether the mark is that token's. The same token sent again answers alike.
- `POST withdraw-url` with `{"subject", "token", "deadline"}`: remove the mark only where it is that token's, leaving any other mark or none, and answer `204` once that is settled, whether or not a mark went. The same token sent again answers alike.
  - Compare and delete on the subject's own mark row, in one atomic step, as enroll sets it: for example `DELETE … WHERE subject = ? AND token = ?`. Compare the token exactly: no prefix, case folding or normalization.
  - Never compare the token in another table and then delete the mark, nor read the token and then delete unconditionally: an enroll between the two would lose its mark.
  - Answer `204` only once the delete, or the finding that the mark is another's, is durable. A database failure, an unknown outcome or a deadline passed is any other answer, which the provider reads as unavailable.
- Per subject, the calls take effect one at a time, in the order they are answered. An answered write survives a crash or a failover, and no read answers older than the last answered write: no lagging replica or cache answers a read.
- Never carry out an enroll or a withdraw received after its `deadline` (epoch milliseconds on the provider's clock): the provider stopped waiting for it then. Keep the ledger's clock synchronized with the provider's hosts.
- Any other answer, `404` included, makes the call unavailable (`503`), never "holds none".

**The deadline.** As for the second-factor witness: the time a write is sent plus the time outbound waits for the call, `passkey-witness-http.timeout` (default `5s`) or `outbound.timeout` where that is shorter.

**When the provider asks it.** A registration marks the subject once its passkey is written; a removal that empties the subject's list withdraws the mark by its token; a reset withdraws it too ([Resetting a subject's passkeys](#resetting-a-subjects-passkeys)). Every passkey login reads it, and under `refused-when-held` so does every password login outside the exempt group. The contract test `passkeyWitnessContract` (`@mod/passkey-witness/testing`) checks these promises of a witness, and can be pointed at the ledger through `passkey-witness-http`.

**While the ledger cannot answer.** Registrations, removals, passkey logins and, under `refused-when-held`, password logins outside the exempt group answer `503` until it answers; a reset answers `stopped` at `passkeys`.

## Filling the passkey witness's marks

With a passkey witness (`passkey-witness-http`, matched with the passkeys by `passkey-witnessing`), a subject is marked at the ledger once it registers a passkey, so a passkey store that loses its records never reads as holding none. A subject who registered before the witness was composed, and has registered nothing since, carries no mark: if the store then loses its passkeys, the subject reads as holding none.

Once the witness is composed on every instance, run `pnpm run passkey-backfill` in the app, with its configuration, giving it the subjects on standard input, one a line (for example `pnpm run passkey-backfill < subjects.txt`). It reads only the subjects it is given: give it every subject that may hold a passkey (from the user ledger, or every subject you know). It builds the app without serving anything, and marks each subject that holds a passkey and carries no mark. It prints only how many it found in each case, never a subject:

- `marked`: the subject held a passkey with no mark, and now has one.
- `held`: the mark was there already, or another request set it meanwhile.
- `none`: no passkey written and no mark.
- `pending`: only a registration not yet finished is written; the mark is left as it is. Run it again for the subject once the registration ends or its time runs out.
- `inconsistent`: a mark stands that the backfill did not set, beside no passkey written; it is left as it is (see below).
- `unknown`: an answer the script does not know (a later release's).
- `failed`: the ledger or the store could not answer, a line was longer than a subject may be (255 bytes), or another failure stopped the run.

It exits 0 when none failed and none was unknown, else 1: run it again on the same list until it exits 0. A line too long counts as `failed` on every run: fix the list. A failure that is not an outage stops the run at that subject, and the subjects after it are not read: counts that add up to fewer than the subjects given mean it stopped, and it stops at the same place on every run until the cause is mended. It exits 78 when the app's boot is refused. Standard error gets only fixed lines: how many refusals refused the boot (exit 78), that the boot failed or the run stopped on an unexpected error (exit 1), and that 0.17's variables are left set, naming none. None carries a subject, a configured value or an error's words: to read why, start the app with the same configuration. The app's `src/passkey-backfill.ts` comes with an app generated with 0.19 that composes `passkey-witnessing`; for one generated before, generate the project again.

**A mark beside no passkey** (`inconsistent`) is either a store that lost the subject's passkeys, the case the mark is there for, or a mark that outlived them (a removal that emptied the list while the ledger could not answer). Check the passkey store first: where it lost records, restore it before anything else. Where you know the subject holds no passkey, an operator's passkey reset of the subject (`passkeyReset.reset`, or `mfaReset.run` where `mfa-reset-passkeys` is composed) withdraws the mark; run the backfill once more and check `none`.

## Passkey logins into a session

`login-passkey` logs a browser in with a passkey (the page's side is in [your login page](login-page.md#a-login-with-a-passkey)). What it needs and changes:

- **The user ledger answers by subject.** A passkey names its subject, not a username, so the login asks `users` for the user by subject. With a ledger over HTTP, set `users-http.subject-url`: without it every passkey login answers `503`. A subject the ledger answers not found (`404 {"error": "not_found"}` or `410 {"error": "gone"}`) is refused. Any other `404`, a bare one included, is a failure: the login answers `503`. `webauthn-login`'s grant at the token endpoint asks the same: without `subject-url` every grant answers `503`, and a subject the ledger answers not found gets `invalid_grant` (audit reason `unknown_user`).
- **A passkey whose authenticator verified the user proves a second factor too** (amr `pop` and `mfa`), so the second-factor gate lets the login in without asking a factor, and `mfa.mode = required` is met without one. That the user was verified is the authenticator's own word: registration asks no attestation, so nothing proves how the authenticator checked the user, or that it did. A passkey synchronized between devices can be stolen with its account at the platform; where that must not stand for a second factor, set `login-passkey.counts-as-mfa = false`, and a user holding a factor is asked it after the passkey.
- **With a passkey witness, every passkey login reads the ledger** before the session opens, and fills the subject's mark there if it is missing. While the ledger cannot answer, passkey logins answer `503`.
- **Each route counts its requests per source** (`login-passkey.attempts` per `window`), apart from the password login's.

### Refusing passwords of passkey holders

`login-passkey.password = refused-when-held` refuses a password login of a subject holding a passkey, answered as a wrong password (`401 invalid_credentials`), and records `passkey.password_refused` with the subject. It is checked before a second factor holds the login, and again when a held login resumes: refused then, the second-factor route that resumes it answers `403 {"error": "login_required"}` and clears the transaction's cookie, as for a held login past its time. A federated login whose upstream amr is mapped to `pwd` is refused too; map it otherwise where that must not happen.

1. Compose a passkey witness (`passkey-witness-http`): boot is refused in this mode without one, as a passkey store that lost its records would read as holding none and let a stolen password in.
2. With the witness on every instance, run the backfill until it exits 0 ([Filling the passkey witness's marks](#filling-the-passkey-witnesss-marks)): a subject not yet marked whose store is lost would read as holding none.
3. Set `refused-when-held` on every instance. Users who must keep signing in by password are in the group `login-passkey.password-exempt-group`.

While the ledger cannot answer, every password login outside the exempt group answers `503`: whether its subject holds a passkey is read with the witness. A user who removes their last passkey signs in by password again, unless the ledger could not answer that removal (it answers `503`): the mark then stays beside no passkey, and every password login of the user answers `503` and records `passkey.enrollment_inconsistent` with `at: held` until an operator resets their passkeys, as [a mark beside no passkey](#filling-the-passkey-witnesss-marks) says. One who loses every passkey signs in by password only in the exempt group, or after an operator resets their passkeys.

## Resetting a subject's passkeys

`passkeyReset.reset(subject, { requestedBy })` (`passkey-reset`) ends the subject's sessions, empties its passkey list, withdraws the witness's mark, and ends the sessions again. `mfaReset.run` does the same as one of its parts where `mfa-reset-passkeys` is composed beside `passkey-reset`. Each run records `passkey.reset` (or `mfa.reset` with `parts`).

- `{kind: "done", removed}`: every step ran. `removed` counts the list entries taken off, pending ones and old entries 0.18 left among them, not the passkeys that could sign in.
- `{kind: "stopped", at}`: a step was unavailable (`sessions`, a boundary; `passkeys`, the removal); run it again once the store, the ledger or the revocations answer. A `removed` comes with a stop at the second boundary only.
- A failure that is not unavailable is thrown, once the run is recorded.

`done` says every step ran, not that no passkey is left. A registration whose challenge was made after the first boundary, written after the removal and admitted before the second boundary, stays usable; so does one made after the reset. So:

- **To recover from a leaked passkey**, stop the subject's work first: no new login, session or passkey registration for the subject, and wait for the running ones to finish. Then reset, check the subject with the backfill (`none`), and let the subject back in. Without that, someone holding the leaked passkey can sign in between the first boundary and the removal and register a passkey of their own that the reset leaves.
- **While 0.18 instances still run**, which write a passkey's record and the list apart, these guarantees hold only once they and the requests they took are gone.
- **A subject whose store lost its records**, the mark alone left, is mended by a reset, which makes the subject's holder anew: stop the subject's work first, as above.

## Passkeys registered from a device

`device-passkeys` lets an app that signs in by its device's key register a passkey with no browser session, and lets a login by that passkey, with a proof by the key beside it, say `hwk`. What that promises is in [the security model](security-model.md#passkeys-bound-to-a-device).

**Setting it up.**

1. In `jwt-bearer.issuers`, the devices' issuer has `subject = linked`, its `upstream`, and `sender-proves-signer-key`, without which boot is refused (step 4 says which value); `signer-keys-http` names the same `issuer` and the ledger's `keys-url`. The ledger gives each device a signer of its own, and answers `"storage": "hardware"` only where it checked every key of the answer as it was enrolled. The app makes each assertion's `jti` of 128 bits or more at random, never a counter or a time: the devices of one issuer share one record of used `jti`s, and an assertion whose `jti` another device used is refused.
2. The user ledger finds a user by the linked signer and by subject: over HTTP, set `users-http.upstream-url` and `users-http.subject-url`.
3. Compose `device-passkeys` and `dpop` (whose nonce, asked by default, needs `dpop.nonce.secret`, one for every instance), and name the issuer in `device-passkeys.issuers`.
4. Have the app send a DPoP proof by the key that signs the assertion with each JWT bearer grant, then set `sender-proves-signer-key = true` on the devices' issuer, so nobody else gets a token here by an assertion. Until then write `false`, and `jwt-bearer.sender_unproved` tells each token issued with no proof by a key of the signer, by its client: the setting refuses the app versions that send none, so set it once you serve none of them. The log does not tell versions of one client apart, nor count grants refused before a token. Under the default `dpop.nonce.required`, a proof without the nonce is answered `use_dpop_nonce`, and the app sends the same assertion again with a new proof. The proof's algorithm is one `dpop.algorithms` takes, and a client with `sender-binding.kinds` names `dpop` there.
5. Where the app keeps second factors, compose `device-passkeys-mfa` beside `mfa`. Where it keeps none, set `device-passkeys.second-factors = none`. Boot is refused until one of the two is so.
6. To have tokens carry an acr, name it in `acr.values`, as `"phrh": [["pop", "hwk"]]` and `"phr": [["pop"]]`, and set `webauthn-login.acr-values = true`. The app sends `"acr_values": "phrh phr"` in the grant. One not met never refuses the login, so whoever needs `phrh` reads the token's `acr`.
7. Where a passkey must not stand for a second factor at a browser login, one a device's key let in among them, set `login-passkey.counts-as-mfa = false`.

**What the app does.** Each proof is a JWT by the device's key, of the `typ` and claims the card of `device-passkeys`' `proof` gives.

1. To register: `POST /oauth/device-passkeys/registration/options`. Answered `assertion`, use a passkey the user holds and ask again with it. Answered `creation`, create the passkey and send it to `/oauth/device-passkeys/registration/verify`.
2. To log in: the passkey grant with `device_proof`, and a DPoP proof by the same key. Where a nonce is asked (the default), send the grant first with its DPoP proof and neither `assertion` nor `device_proof`, and take the nonce from the `DPoP-Nonce` of the answer, `use_dpop_nonce`: the assertion is then sent once, while that nonce is taken (`dpop.nonce.ttl`). An API that needs the device reads `hwk` in the token, or an acr only it meets: a login without `device_proof` is taken too, and says `pop` alone.
3. To remove a passkey: ask the options route with no assertion. Answered `assertion`, use the passkey to remove and send it to `/oauth/device-passkeys/removal`, with a proof whose `purpose` is `removal` and whose `challenge` is the one answered. `200` says it is gone. To register another, ask the options route anew.

**Watching it.** Keep the audit events with a receiver that keeps their attributes, and tell the user of each `device_passkey.registered`. Treat `device_passkey.registration.unsure` as registered: the answer failed, though the passkey may be usable. `first` says whether the subject held no other passkey when this one was sent in, not whether one was used to register it. Where a login says `pop` and not `hwk`, `device_passkey.login` says why in its `result`.

Tell the user of each `device_passkey.removed` too. After a `device_passkey.removal.unsure` the passkey may be gone or not: a login with it tells. Where the options route goes on answering `503` though the ledgers and the store answer, and `passkey.enrollment_inconsistent` is recorded, follow [a mark beside no passkey](#filling-the-passkey-witnesss-marks).

**A lost or stolen device.**

1. Revoke the device at the ledger: its proofs are refused from then on. A passkey registered from it still logs in without one, as `pop`.
2. Look for the subject's `device_passkey.registered` and `device_passkey.registration.unsure` since the loss. Unless every passkey is known to be the user's and none is on the lost device, [reset the subject's passkeys](#resetting-a-subjects-passkeys), stopping the subject's work first as it says: a registration under way as the device was revoked may still finish.
3. Tokens and refresh families already issued go on. To end them too, [revoke the subject](#revoking-a-user-from-the-ledger), which also says what that leaves.

**A new device.** A passkey synced to it was registered from the old one, so its logins there say `pop`, and the platform may refuse to create another while the subject holds that one. To have `hwk` on the new device, the old passkey is removed first and one is registered there:

1. Check that the user can register from the new device and has another way to sign in meanwhile. A subject holding a counting second factor registers and removes none from a device, and one holding another passkey must be able to use it.
2. Where the old device is no longer used, revoke it at the ledger. From the last passkey's removal until the next is registered, any of the subject's devices' keys lets a first one in, and a registration begun then can finish after it. Under `login-passkey.password = refused-when-held`, the subject's password logs in again too.
3. The user removes the old passkey: from the new device, by using it there, or from a browser session (`POST /oauth/webauthn/registrations/remove`). Where they can do neither, an operator [resets the subject's passkeys](#resetting-a-subjects-passkeys).
4. The user registers from the new device, at once. After a reset, its proofs are refused (`401`) until `jwt-bearer.clock-skew` (default `30s`) has passed.

The passkey removed no longer logs in from any device it was synced to, though the platform may still show it, and the next says `hwk` only on the device it is registered from. So have the app ask the user, never replace a passkey only because a login said `pop`.

## Checking outbound peers' revocation

`outbound` checks the revocation of each HTTPS peer's certificate by CRL before a request goes, where `outbound.revocation.hosts` lists the hosts its CRLs are fetched from. In 0.20 it warns and sends; from 0.22 it refuses a peer revoked or unconfirmed (`accept-unconfirmed` aside).

- **Find a peer's CRL hosts:** `openssl s_client -connect idp.example.com:443 -showcerts </dev/null`, then for each certificate but the root, `openssl x509 -noout -ext crlDistributionPoints`. List each `http://` host in `outbound.revocation.hosts`; `outbound.allow` and `deny` hold for them too.
- **Read the warnings:** `outbound.revocation_unconfirmed` gives a reason and a count, at most once a minute per reason; `outbound.revocation_revoked` a count. Neither names a host.
  - `unlisted`: a CRL host is not in `outbound.revocation.hosts`. `https-only`: the CA publishes its CRL over https alone, which is not fetched. `unsupported`: no point for every reason, or one past 2 KiB.
  - `proxy-refused`: the egress proxy refused the plain-http GET (403, 405 or 407), as one that takes CONNECT alone does. Let it take GET to the hosts in `outbound.revocation.hosts`, or list them in `outbound.direct-hosts`.
  - `unreachable`, `refused`, `too-large` (past 1 MiB), `malformed`, `stale`, `signature`, `issuer`, `rollback` (an older CRL than one seen): the CRL host or the CRL itself; a failure is held `outbound.revocation.failure-lifetime` before it is fetched again.
  - `path`: the peer's chain is outside the path rules (server authentication on every certificate, RSA of 2048 bits at least, EC on P-256/384/521, six intermediates), or every path it gives runs through an intermediate it sent that the platform's store does not hold with an RSA exponent over 64 bits or a key neither RSA nor EC, or through an RSA signature shorter than its signer's modulus, or choosing one would check more than 28 signatures, as many certificates under one name can ask, though TLS took it. `revocation-state-full`: more issuers or revocations than the bounds keep; a restart clears them.
- **A private CA** cannot be confirmed: a CRL is fetched at public addresses alone. Under `--use-openssl-ca` the platform store's OpenSSL directory is not read, so those roots cannot be confirmed either.
- **Large CRLs:** one past 1 MiB is not read. CRLs are read one at a time per process.
- **Replay:** an older CRL not yet seen may be served until its next update, a CA's CRL period (up to ten days for a public TLS CA's subscribers). A restart forgets which CRLs were seen.
- **Before 0.22:** clear every reason above, or set `outbound.revocation.accept-unconfirmed` where a peer cannot be confirmed (every start warns `outbound.revocation_unconfirmed_accepted`); with no `hosts` and no `accept-unconfirmed`, 0.22 refuses to boot.

## Name resolution

`outbound` resolves names as the system does, hosts file included. By default (`outbound.resolution = helper`) it does so in two helper processes it starts at boot, one for the deployment's own names and one for names an outside party chose, so a request whose lookup does not answer by its deadline stops waiting on it, and a helper no one waits on any more is ended and started again, within its limits on restarts.

- **Size the task for them.** Each helper is a Node process of about 50 MB (Node 24.22; it follows Node's own size), so the two take about 100 MB beside the app, and boot takes about 35 ms longer. A helper whose share is none (`max-lookups` at 1) is not started.
- **They take nothing of the app's environment** but `LOCALDOMAIN`, `RES_OPTIONS` and `HOSTALIASES`, which the system's resolver reads, and their thread count. Nothing else of the environment, secrets included, reaches them.
- **Where no process may be started** (a seccomp profile or a process limit that forbids it), boot is refused at `outbound.resolution`. Allow the two processes, or set `outbound.resolution = in-process`: names then resolve in the app's process as in 0.18, no deadline stops a lookup, and at most half of Node's threadpool (`UV_THREADPOOL_SIZE`, 4 unless set) resolves at once. It never falls back by itself.
- **What it warns:**
  - `outbound.resolver_fault` (`pool`, `reason`): a helper failed (`ipc`, `answer`, `ready-timeout`, `exit`, `spawn-failed`) and is ended and started again after a backoff of 100 ms to 5 s. Its running lookups fail `unreachable`, and the pool's new lookups fail `busy` until a helper is ready again.
  - `outbound.resolver_recovered` (`pool`): a helper started again answered.
  - `outbound.resolver_restarts` (`pool`, `restarts`): more than 30 restarts after a fault in 60 seconds; that pool's lookups fail `unreachable` at once until the window frees. Look at the faults before it.
  - `outbound.resolver_stuck` (`pool`), every 30 seconds: a helper killed has not ended. Its lookups' places stay held, so that pool's lookups fail `busy`. Restart the instance.
- **What is no fault.** A lookup answered with any system error code fails that lookup alone, with no `outbound.resolver_fault` and no helper restart; only a malformed answer is a fault.
- **What it does not warn.** A helper is ended without a warning when no one waits on its lookups any more. Past 60 such ends in 60 seconds, the helper is kept, its places held until its lookups answer, and new lookups fail `busy` while no place is free, again without a warning.
- **What callers log.** A lookup that fails shows in its caller's log as outbound's failure: `busy` where the pool has no helper ready or no place free, as well as past `max-concurrent`, and `unreachable` where a helper failed under it. A `busy` with no load behind it is a helper, not a limit to raise.

## The TLS connection to a metadata document's host

With `clients-cimd` composed, `outbound` makes the TLS connection to a document's host in a helper process of its own, started for that connection and ended with it, at the request's deadline at the latest.

- **Size the task for it.** One runs at a time, a Node process of about 50 MB, beside the two of [Name resolution](#name-resolution); a fetch takes about 25 ms longer.
- **Where no process may be started**, boot is refused at `clients-cimd`. Allow it, or do not compose `clients-cimd`: no setting makes the connection in the app's process.
- **Where one does not start later**, is ended by the system (out of memory, for one), or another document is being fetched, the fetch fails `busy`: the client id is none for that request and is not remembered as refused.
- **The one place is held through the check of the host's certificate** where `outbound.revocation.hosts` is listed, a CRL's fetch among it: a CRL host that answers slowly holds up the other documents, until the request's deadline.
- **It takes nothing of the app's environment** but `OPENSSL_CONF`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and `NODE_EXTRA_CA_CERTS`, and trusts the authorities the app trusts. An OpenSSL provider found through `OPENSSL_MODULES`, and node's own flags but `--use-openssl-ca`, do not reach it.

## Probes and alerts

### Probes

- **Liveness**: `GET /_healthcheck` answers `200` while the process serves requests, and checks no dependency. Restart an instance on it alone; the generated image checks it.
- **Readiness**: `GET /readyz` answers `200` when every probe the composed modules contribute (Redis's, for one) passed within `http-ops.readiness-deadline`, and `503` otherwise, never naming what failed. Take an instance out of the load balancer on `503`, and do not restart it for that: it is ready again once the dependency is.

### What to alert on

`metrics-prometheus` publishes the counts at `metrics-prometheus.path` (default `/metrics`); limit who may scrape it at the proxy.

- **`auth_dependency_up` is 0** for a probe: that dependency is down, and `/readyz` answers `503`. The probe's name says which.
- **`auth_rate_limit_uncounted_total` rises**, by `limit` (`requests` or `attempts`): a rate limit could not count, usually because the store is down. Attempt limits then refuse with `503`; request limits refuse too, or let requests through uncounted where `rate-limit.fail-mode = open`.
- **`auth_audit_events_lost_total` rises**, by `receiver`: a receiver is not taking events, so the audit trail has a gap. The warning `audit.receiver_losing` says why.
- **The log goes silent** while the process serves, or `auth_audit_events_lost_total` rises for `stdout`: standard output's reader has gone. Its lines are dropped, uncounted, and the process keeps serving; it no longer exits for a supervisor to restart it. Restart the instance, or mend what reads its output.
- **`http_request_duration_seconds`**: the rate of `5xx` answers and the latency, by method and route. A `499` is a client that closed before the answer.
- **The process**: the Node defaults, prefixed `auth_provider_` (event loop lag, memory, handles).
- **Warnings in the log**: a failed periodic run, probe or stop hook is one warn line naming it. `outbound.resolver_restarts` and `outbound.resolver_stuck` mean names do not resolve; see [Name resolution](#name-resolution).

## Stopping

On SIGTERM or SIGINT the app stops taking new connections, lets requests in flight finish, and runs each module's stop hook, all within `kernel.stop-deadline` (default `30s`). Give your orchestrator a longer grace period than that.

Audit events still being delivered at stop are awaited until the same deadline. Any still under way then are lost and counted: watch `auth_audit_events_lost_total`, by `receiver`, and the warning `audit.receiver_losing` with `failure: stopped`, which a receiver already losing events (`failure: backlog`, say) does not log again: the metric counts what it lost at stop.
