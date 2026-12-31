# evidence

Internal module of `device-passkeys`: whether a passkey login is device-bound, judged by the device proof beside its assertion.

## Responsibilities
- Judges the member `device_proof` of a passkey login (`webauthn-login`'s `passkeyEvidence`), and adds `hwk` where the login is device-bound.
- Records what each proof came to (`device_passkey.login`, `device_passkey.login.refused`).

## Not here
- The proof itself (`proof`). The assertion, and the login's token and refresh family: `webauthn-login`. Reading the request's binding: `sender-binding`.

## Offers
- `deviceEvidenceIn` (the build context) → the evidence.

## Invariants
- The proof is verified only by a key the request's own binding proves, so whoever sent the request holds the device key.
- Refused, in this order: a request that proves no binding, a proof `proof` refuses, and one whose subject is not the passkey's. A device that cannot be told is unavailable, never a login without it.
- A proof that holds adds `hwk` only where the passkey was registered on that device, the ledger says its keys are in hardware, and the user was verified (unless the section says otherwise). Any other adds nothing: the login goes on as one without a proof.
- Boot is refused where no binding composed proves a key.
- No event holds the proof, the signer's name, the device's digest or the passkey's id.

## Depends on
- `audit`, `sender-binding`, `webauthn-login` (the evidence's shape), `kernel` (the build context); the package's `proof`, registrar, audit events and section
