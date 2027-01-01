# signer-keys-http

## Responsibilities
- Contributes one issuer's signer keys to `jwt-bearer`: asks the operator's HTTP ledger for a signer's public keys on every assertion, through `outbound`, so a revoked device stops at once.
- Reads each answer once, at this boundary, into `jwt-bearer`'s answer.

## Not here
- Verifying the assertion, the subject's shape, and the algorithms the grant takes (`jwt-bearer`). Whether the ledger may be reached, redirects, and the caps on size and time (`outbound`). Which devices hold which keys (the ledger's).

## Offers
- Composition definition (a contribution to `jwt-bearer.signer-keys`, keyed by its issuer, declaring `perSigner`). Opt-in: no axis's default, so composing `jwt-bearer` alone never brings it.
- Operator section: `issuer` (required: the `iss` it answers for, one of `jwt-bearer`'s `issuers` with no keys of its own); `keys-url` (required: the URL whole, https or a plain-http pair outbound names, no fragment); `credential` (optional: `keys`' `bearerToken` of at least 32 bytes of key material, never a `REPLACE-` sample), sent on every call; `timeout` and `max-response-size`, each narrowing outbound's cap, written with its unit.
- `./testing`: `signerKeysLedger`, a fake ledger of one issuer's signers, one key each and no two the same, to enroll and revoke; it answers the call below, and refuses one without its credential or for another issuer with a status read as unavailable.
- The call: `POST {keys-url}` with the URL as written, nothing added; `Content-Type` and `Accept: application/json`; `Authorization: Bearer {credential}` when one is set, none otherwise; the body `{"issuer", "subject", "kid"}`, `kid` only where the assertion names one.

  | Answer | Read as |
  |---|---|
  | `200`, a JSON object with `keys`, a list of JWKs, `algorithms`, optional, among those there are to take (`jwt-bearer`'s `takenAlgorithms`), and `storage`, optional, a string | the keys `public-keys` reads as public alone, and the algorithms, or the grant's defaults (`EdDSA`, `ES256`, `RS256`) when none are named; `hardware` where `storage` is `"hardware"`, and nothing said of how they are kept for any other or none |
  | `404` (not known) or `410` (known, and revoked), or a `200` whose `keys` is empty (no key now) | none |
  | anything else, included a `200` with no key `public-keys` reads as public alone, one naming an algorithm there is none to take, and one whose `storage` is no string | unavailable |

## Invariants
- Nothing is kept between assertions: each asks the ledger again.
- A JWK is handed on only where `public-keys`' `publicMembers` reads it as public alone: its type's public members, each a string in its one form, and members that describe it (`kid`, `alg`, `use`, `key_ops`); an answer with no such key is unavailable, and one with some left out logs `signer-keys-http.keys_dropped` with their `count` alone.
- The ledger is reached only through `outbound`, at the URL's host alone; a redirect is not followed. The URL is an internal destination (`narrower`: `internal`), named to `outbound` as itself: a private address is reached only when its host is in `outbound.internal-hosts` or, over plain http, when `outbound.plain-internal` names its `host:port`, and only at that URL's origin (scheme, host and port).
- Boot is refused on a `keys-url` that outbound's destination policy refuses (saying which of `outbound`'s keys to set, by `outbound.refusals`), and on a `credential` that `outbound.credentials` will not send there (at `credential`); `outbound` sends the credential as its `credential`.
- A destination refused when sending, or no answer in time or size, is unavailable. Each failure logs one `signer-keys-http.ledger_failed` warning with its status, or its kind alone: outbound's refusal reason or failure, `no-answer` or `malformed`. None is not logged. No text or bytes from the ledger, nor the credential, are logged.
- Holds no state, so it is safe on multiple instances.

## Deployment
- The ledger answers each signer's own keys alone: a key it answers for one subject it never answers for another. The contribution declares this (`perSigner`), and the HTTP call cannot hold the ledger to it: it is the ledger's deployment that keeps keys apart by signer.
- Whoever takes a signer as one device (`jwt-bearer`'s `signerProofs`) needs the ledger never to answer the keys of two devices under one signer.
- The ledger answers `"storage": "hardware"` only where it checked, when each key of the answer was enrolled, that hardware holds it and does not give it out, by the platform's key attestation for one. How it checks is the ledger's; nothing here can.

## Depends on
- `kernel`, `jwt-bearer`, `outbound`, `outbound-policy`, `url-setting`, `keys` (the credential's rule), `public-keys`; its takes name `credentialPolicy` (`outbound.credentials`) with or without a `credential`, as `outbound` provides it beside `outbound`, so a module of your own providing `outbound` provides it too
