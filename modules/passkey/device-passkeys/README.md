# device-passkeys

## Responsibilities
- Owns what a device-bound login is, as the first invariant says, and adds `hwk` to its amr: it judges the device proof a passkey login's request holds beside the assertion.
- Registers passkeys from a device-ID sign-in, each kept as registered on its device, and removes the one asserted beside a device's proof.
- Internal modules, each as its own card says: `proof`, `evidence`, `exchange`, `assertion`, `registration` and `removal`.

## Not here
- Which signers are devices' and what keys they hold: the ledger's, told through `jwt-bearer`, whose `signerProofs` verifies the proof.
- The passkey login, its token and its refresh family: `webauthn-login`. Keeping passkeys, and through whom each was registered: `passkeys`.
- Which acr a device-bound login meets: the operator's table (`acr`).

## Offers
- Composition definition (`./module`). Opt-in.
- The member `device_proof` of the passkey grant (`webauthn-login`'s `passkeyEvidence`), judged by `evidence`: a device proof, as `proof` reads it.
- `deviceProofType`: the proof's `typ`, `device-passkey+jwt`, declared at `jwt-bearer`'s `signerProofTypes`, so no proof is taken as an assertion.
- Extension point `secondFactorHolding` (`SecondFactorHolding`: `declaredBy`, `held`): whether a subject holds a second factor that counts, told by one reading (`device-passkeys-mfa`'s, beside `mfa`). The registration and removal routes ask it; no login does.
- Routes `POST /oauth/device-passkeys/registration/options` and `/verify` (`registration`), and `/oauth/device-passkeys/removal` (`removal`).
- Audit events `device_passkey.login`, `.registered` and `.removed`; `.login.refused`, `.registration.refused` and `.removal.refused`; `.registration.unsure` and `.removal.unsure` (declared in `./audit-events`).
- Operator section: `issuers` (required: the entries of `jwt-bearer.issuers` whose signers are devices, each linked, its keys contributed); `proof-lifetime` (`10s` to `5m`, default `60s`); `hwk-requires-user-verification` (default true); `second-factors` (`gated`, the default, or `none`); `requests` (1–100000, default 30) in `window` (`1s` to `1d`, default `1m`), over the registration and removal routes together.

## Invariants
- `hwk` here says that one request held a proof by a key the ledger says is in hardware, and an assertion by a passkey registered on that device, whose authenticator said it verified the user. It says nothing of how the passkey itself is kept, nor that the two were in one place: an assertion carried from another device while the device's key signs is device-bound too.
- A login with no `device_proof` is as if this module were not composed; one with a proof that does not hold is refused, never taken without it.
- A login's proof is for the client it names, whatever `client` its issuer's entry has at `jwt-bearer`.
- A device is one signer of one issuer, named by the digest `proof` makes. Another module's registrations, and a device's under another issuer, are never its own.
- With `hwk-requires-user-verification = false`, a passkey used without user verification counts too, and every start warns `device-passkeys.user_verification_not_required`.
- Boot is refused, with every reason at once, on each issuer whose signers cannot prove, where no binding composed proves a key (`dpop` does), and where `second-factors` and `secondFactorHolding` do not agree: `gated` needs exactly one reading there, `none` takes none.
- `second-factors = none` is the operator's word that the app keeps no second factors, and every start warns `device-passkeys.second_factors_unread`: said of an app that keeps them, a subject holding one registers and removes passkeys from a device.
- A device's key alone lets a subject's first passkey in, and that passkey counts as any other: at a browser login it is a second factor where the operator takes passkeys as one and its user was verified (`login-passkey`).
- Holds no state of its own, so it is safe on many instances.

## Deployment
- The ledger never answers two devices' keys under one signer, or a passkey registered on one is device-bound on the other.
- The ledger says a key is in hardware only where it checked that when the key was enrolled.

## Depends on
- `kernel`, `audit`, `http`, `jwt-bearer`, `labels`, `passkeys`, `rate-limit`, `request-source`, `sender-binding`, `subject-revocation`, `webauthn`, `webauthn-login`

## Vocabulary
- device: one signer of an issuer the section names.
- device key: a key the ledger answers for that signer.
- device proof: a JWT a device key signs, beside a passkey.
- device-bound: of a login that gets `hwk` here.
