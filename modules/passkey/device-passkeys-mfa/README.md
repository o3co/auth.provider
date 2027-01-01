# device-passkeys-mfa

## Responsibilities
- Tells `device-passkeys` whether a subject holds a second factor that counts, by `mfa`'s own reading, bridging the two.

## Not here
- Which factors count, and judging them against the witness: `mfa`, whose reading `mfa-reading` offers. What a held one means for a passkey on a device: `device-passkeys`.

## Offers
- Contribution to `device-passkeys`' `secondFactorHolding`, declared by this module's name: `mfa-reading`'s `countingHeld`, asked as a binding (`mfa-extensions`' `Asked`).

## Invariants
- The answer is `countingHeld`'s as it is: a subject the witness marks while holding none is unavailable, never told as holding none. The question goes on as a binding's, so whoever records such a subject says so.
- Nothing is kept: each question is asked anew.
- Comes once `device-passkeys` and `mfa` are both composed, through `combinations`.

## Depends on
- `kernel`, `device-passkeys` (the point), `mfa-reading` (the reading), `mfa` (which provides it, so that it comes with this module)
