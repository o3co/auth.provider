# webauthn-login

## Responsibilities
- Contributes the passkey login grant `urn:o3co:oauth:grant-type:webauthn` to `grants`' grant extension point.
- Answers request options for a passkey login: the same for everyone, the challenge made for the client that asks.
- Declares the amr this login gives: `pop` (OpenID Connect EAP ACR Values), which means only possession of the key, says nothing of how it is kept, and includes no user verification. What contributed evidence proves is added to it.

## Not here
- Keeping credentials and challenges: `passkeys`, which checks the ceremony through `webauthn`.
- Client authentication, the body a grant takes, and whether it is allowed: `token-endpoint`.
- Refresh families: `refresh`. The token format: `tokens`.
- A browser login: there is none, so no session opens.
- The table of acr and the amr that meet each: `acr`.
- What evidence beside an assertion means, and checking it: the module that contributes it.

## Offers
- Composition definition, `webauthnGrantType` (`urn:o3co:oauth:grant-type:webauthn`), and `passkeyAmr` (`["pop"]`).
- The grant takes a JSON body only: `assertion` (the authenticator's response, an object), `scope`, and `acr_values` where `acr-values` is on.
- Extension point `passkeyEvidence`, keyed by the member of the grant's body it reads (`PasskeyEvidence`: `member`, `adds`, `judge`): asked with that member as sent, what the assertion showed and the request's client and binding, it adds amr, adds none, or refuses.
- Route `POST /oauth/webauthn/authentication/options`: takes JSON, a form or no body, and reads only `client_id`; declared to take requests from other sites.
  - It answers `passkeys`' options with `no-store`, their challenge made for that client.
  - A missing `client_id`, or one that is not one non-empty string, is `400 invalid_request`.
- Audit event `passkey.login.refused` (declared in `./audit-events`), with `client` and `reason`: a kind from a fixed list, one per refusal of `passkeys`, `authentication_revoked`, `unknown_user` and `evidence_refused`, whose own why is its contributor's to audit.
- Operator section: `requests` (1–100000, default 60) in `window` (1s–1d in whole seconds, written with its unit, default `1m`), for the options route; `acr-values` (default `false`), whether the grant reads `acr_values` and answers an acr.
- Contribution to `acr`'s `grantAmr`: `pop`, and `pop` with all that evidence may add; no set with `acr-values` off. The amr evidence adds are told as one set, so a table's acr may boot whose amr never come together.
- With this package composed, `acr` is too, and with it what modules offer the table (`mfa-acr`, beside `mfa`): the metadata lists that whatever `acr-values` is.

## Invariants
- Order: the shapes of the assertion and `acr_values`, then `passkeys` (user handle, the challenge once and its client, signature, count), then the scope, then the subject's revocation boundary, then `users`, then the evidence whose member the request has, then the access token, then the refresh token.
- Evidence that refuses is never read as absent: it is the same `invalid_grant`, with nothing issued. A request without its member is as if there were none.
- Evidence adds only amr it declares; another, or an answer of no known kind, throws a TypeError. Boot is refused on evidence of a member this grant reads (`assertion`, `scope`, `acr_values` whatever the setting), and on one that declares no amr or `pop`. A member the token endpoint reads is the contributor's mistake, not caught at boot.
- With `acr-values` on, the token's acr is the first of `acr_values` its amr meet, one only this grant can meet too, else `acr`'s current one; none met is never a refusal, and none asked is none answered (an empty one asks). One neither a string nor null is `invalid_request`.
- A missing assertion is `invalid_request`; one that is not an object is `invalid_grant`.
- Every refusal of `passkeys`, the revocation boundary and a subject `users` does not know is the same `invalid_grant`, so no answer tells whether a credential is registered.
- A challenge made for another client is one of those refusals.
- The audit event holds no credential id and nothing else the request sent.
- The subject is the passkey's holder, and `users` must know it (`bySubject`); a subject it cannot answer for is `503`, so a ledger without a lookup by subject answers every grant `503`. A refresh does not ask `users`: a family started before a removal goes on until a revocation or its end.
- The authentication time is when the challenge was made, and is what the revocation boundary is compared with, here and as the access token's standing time at each verification.
- Scope and audience are the client's allowance (`client-allowance`); beyond it, `invalid_scope`.
- The access token is the client's, bound to the request's binding, with the amr and the authentication time, issued through `tokens`' issuance policies without a session; a refusal starts no family. The policies are first asked once `passkeys` has taken the challenge, since only then is the holder known.
- The amr is `pop`, whatever the passkey's backup eligibility, then what evidence added: no attestation is asked, so the assertion tells nothing of how the key is kept.
- The refresh token starts a family bound to no session, only for a client allowed `refresh_token`, after the access token; it carries the same amr, acr and time. Where evidence added amr there is none, and no family: what it proves holds for that request alone.
- The options route lists no credential and reads no store but the challenge's.
- A store that cannot answer is `503`, never a refusal.

## Depends on
- `kernel`, `acr`, `http`, `grants`, `client-allowance`, `passkeys`, `refresh`, `subject-revocation`, `users`, `issuer`, `rate-limit`, `audit`
