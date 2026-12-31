# hints

Internal module of `oidc`: an ID token given back as a hint, judged.

## Responsibilities
- Tells whether a hint is an ID token the provider signed, and whose: its subject, session, client and issue time.

## Not here
- How old a hint may be, and what is done with one (`rp-logout`, `authorize`). The signature and the key (`keys`).

## Offers
- `hintsOver` (`keys`, the issuer's URL, the operator's list of algorithms where there is one) → `idTokenHints`' `check`: valid, sessionless or invalid.
- `hintReaderOf` (a `check`) → `authorize`'s reading of a hint: the subject of one `check` answers valid, an expired one included; any other, one naming no session among them, invalid.

## Invariants
- A hint past 64 KiB is not read, checked before it is parsed or verified: the routes that take one let none longer through (a GET's 16 KiB, rp-logout's 64 KiB form).
- A hint is taken only as an ID token `keys` verifies under `JWT`, from `issuer`'s URL, with a subject, `iat` and `exp`, whatever its `exp` (OpenID Connect RP-Initiated Logout 1.0 §2: an expired hint is still taken); its audience is not pinned.
- The key is of an algorithm the operator lists, or without a list one of the default ring's. So a hint, and a logout that asks nobody because of it, is as strong as the weakest listed.
- Its client is `azp` when the audience names it, else the one audience.

## Depends on
- `keys` and `authorize` (types); the package's contract.
