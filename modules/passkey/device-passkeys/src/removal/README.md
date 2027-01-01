# removal

Internal module of `device-passkeys`: ending a passkey from a device, with no browser session.

## Responsibilities
- Ends the passkey its user asserts beside a device proof, and no other.

## Not here
- The proof (`proof`). How a route meets a request and refuses it: `exchange`. The passkey asserted: `assertion`. The options asserted to: `registration`, whose options route gives them to a subject holding a passkey. Ending a passkey from a session: `passkey-registration`; all of a subject's: `passkey-reset`.

## Offers
- `removalIn` (the build context, the check of a proof, the exchange, the assertions) → the route; `removalRoute`, the same from its parts.
- `POST /oauth/device-passkeys/removal`: `{device_proof, assertion}` → `{}`. The proof's `purpose` is `removal`, and its `challenge` the assertion's.

| Cause | Answer |
|---|---|
| a member missing or of another type, client data that does not read | `400 invalid_request`, not recorded |
| the proof or the assertion refused, the passkey ended meanwhile, or the subject revoked since the challenge | `401 invalid_device_proof`, never which |
| the subject holds a second factor | `403 not_allowed` |
| something cannot be told | `503` |

Before them stand `http`'s own answers to a body that is no JSON object and `rate-limit`'s `429`.

## Invariants
- The passkey is ended on every device that syncs it, whichever registered it: what the device's proof and the passkey, used with user verification, already admit is a registration beside it.
- A subject whose last passkey is ended holds none, so until it registers again any of its devices' keys alone lets a first one in, and a password login refused for holding a passkey (`login-passkey`) is let in again.
- The challenge asserted to serves one use, a registration or a removal: the proof's `purpose` says which, so neither is taken as the other.
- A subject holding a second factor that counts ends none, as it registers none. It is asked once, before the passkey is, so the refusal spends no challenge, and a proof with any assertion beside it tells whether one is held. A factor bound after that, as a revocation after its boundary is read, is taken to come after the removal.
- A `503` from `passkeys` as it ends the passkey leaves it ended or not, and is recorded as unsure. Where it was the last, and a witness's mark was left beside none, the registration routes answer `503` until an operator resets the subject's passkeys (`passkey-witnessing`).

## Depends on
- `audit`, `http`, `passkeys`, `subject-revocation`, `webauthn` (the challenge an assertion answers), `kernel` (the build context); the package's `exchange`, `assertion`, `proof`, audit events and section
