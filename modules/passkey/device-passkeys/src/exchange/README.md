# exchange

Internal module of `device-passkeys`: how its routes meet a request and refuse it, before a passkey is touched.

## Responsibilities
- Builds a route: JSON and no cookie, open to other sites, counted by source under the package's one limit.
- Answers and records a refusal. Asks whether a subject holds a second factor.

## Not here
- What each route does, and which failure gets which answer (`registration`, `removal`). The proof (`proof`). The passkey asserted beside it (`assertion`).

## Offers
- `exchangeIn` (the build context, the reading of second factors, or none where the app keeps none) → `route`, `refusing` (a refusal event → what records a refusal as it, and answers) and `holdsSecondFactor`; `exchangeOver`, the same from its parts.
- The refusals `unproved` (a reason → `401 invalid_device_proof`) and `secondFactorHeld`; `invalid` (a description → `400 invalid_request`), with `unreadable`, one such description; `isObject`; `sourced` (request → the `source` an audit event records, when determined).

## Invariants
- A refusal's answer holds its `error` alone. Its reason is in the record only, with the subject once the proof told it.
- `invalid` records nothing.

## Depends on
- `audit`, `http`, `rate-limit`, `request-source`, `kernel` (the build context); the package's contract, audit events and section
