# registration

Internal module of `device-passkeys`: registering a passkey from a device-ID sign-in, with no browser session.

## Responsibilities
- Admits a registration by the device proof, and keeps the passkey as registered on that device.
- Asks a passkey the subject already holds, and refuses a subject holding a second factor.

## Not here
- The proof (`proof`). The passkeys, their challenges and the limit per subject: `passkeys`. The ceremony: `webauthn`. Registering from a session: `passkey-registration`. How a route meets a request and refuses it: `exchange`. The passkey asserted: `assertion`. Who holds a second factor: the package's `secondFactorHolding`.

## Offers
- `registrationIn` (the build context, the check of a proof, the exchange, the assertions) → the two routes; `registrationRoutes`, the same from its parts.
- `POST /oauth/device-passkeys/registration/options`: `{device_proof, assertion?}` → `{"kind": "creation", "options"}`, or `{"kind": "assertion", "options"}` where the subject holds a passkey and none was asserted. The proof's `purpose` is `registration-options`, and its `challenge` the assertion's, or absent beside none.
- `POST /oauth/device-passkeys/registration/verify`: `{device_proof, response, nickname?}` → `{credentialId, transports?, backedUp}`. The proof's `purpose` is `registration`, and its `challenge` the one `response` answers.

| Cause | Answer |
|---|---|
| a member missing or of another type, a `nickname` that is no label, client data that does not read | `400 invalid_request`, not recorded |
| the proof, the assertion, the new passkey or its challenge refused, or the subject revoked | `401 invalid_device_proof`, never which |
| the subject holds a second factor | `403 not_allowed` |
| the credential is kept already, or the subject holds as many as it may | `409` `conflict` or `full` |
| something cannot be told | `503` |

Before them stand `http`'s own answers to a body that is no JSON object and `rate-limit`'s `429`.

## Invariants
- A subject that holds no passkey is let in by the device's proof alone; one that holds one also asserts it, for a challenge made for this device whose options require user verification, and with it done, whatever `passkeys`' section says. Which of the two holds is told at options: a passkey the subject registers elsewhere before verify does not undo them.
- A revocation since the challenge of the passkey asserted is refused: looked for at options once the new challenge is made, so that verify, which asks by that one, sees any later. Beside no assertion nothing older stands: verify's own proof names the new challenge.
- A subject holding a second factor that counts registers none. It is asked at options, before any passkey is, and again, with the revocation boundary, each time `passkeys` asks whether to go on: before the passkey is written, and after. A factor or a revocation either of them sees leaves nothing usable.
- Options made for one device are redeemed by that device alone.
- A `503` at verify left nothing usable where the passkey was not admitted both times; what `passkeys` could not end may still count toward the subject's limit, as its card says. Admitted, the passkey may be usable, and that is recorded as unsure.
- A proof at options beside no assertion can be sent again while it lives: it makes challenges its device alone redeems, and tells whether the subject holds a passkey or a second factor and, in creation options, the subject and its user handle. One beside an assertion goes no further a second time, its challenge spent. The routes are limited together by source.
- No client is asked, so no answer issues a token.
- Each registration is recorded with its device's digest and whether the subject held no other when it was sent in, which two at once may both say; each refusal of the proof, or of what follows it, with one word from a fixed list, and the subject once the proof told it.

## Depends on
- `audit`, `http`, `labels`, `passkeys`, `subject-revocation`, `webauthn` (the challenge a response answers), `kernel` (the build context); the package's `exchange`, `assertion`, `proof`, registrar, audit events and section
