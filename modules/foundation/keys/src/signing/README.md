# signing

Internal module of `keys`: the provider's own key rings, read at boot, signing and verifying with them.

## Responsibilities
- Reads the operator's `signing`, `next` and `previous` keys, and those of each of `rings`, into rings at boot, refusing any key unreadable or not of its `alg`'s kind; signs claims under a `typ` with the current key asked for and verifies a token by the key its `kid` names.

## Not here
- Publishing the public keys (`jwks`). Reading another party's public keys (`public-keys`).

## Offers
- `sectionWith` (the operator section: the rings' keys, each `kid` unique, with the parts given beside them), `readRings` (the section → the rings), `signer` and `accessSigner` (the rings → `keys` and `accessTokenSigning`), `allRings`, a key's `expired`, and `deprecatedForSigning` (whether an algorithm signs with a curve being withdrawn).

## Invariants
- The next key verifies and is published but never signs; a previous key verifies until its `expires-at`.
- A `next` or `previous` `public-key` written as a certificate is taken for its key, as a private PEM is: the key is the provider's own, so no outside party's certificate is trusted, and the deprecation of certificates as outside keys does not reach it.
- A further ring's keys are all of its one algorithm, held to its kind as the default ring's are to theirs.
- A `kid` is unique in all rings; a token's `kid` names the key that verifies it, after its `typ`.
- An ML-DSA signature is made by the platform's own `sign`; `jose` makes every other.
- Claims holding a null, at any depth, are never signed: the refusal, and the error `keys.null_claims` logged with it, name their key paths, never their values.

## Depends on
- `public-keys` (a JWS's one form, and verifying under a public key); `keys`' contract
