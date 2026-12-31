# algorithms

Internal module of `tokens`: which algorithm signs access tokens, and which are taken, as the section chooses.

## Responsibilities
- Turns the settings `access-token-alg` and `access-token-also-accepted` into the signing and verifying the package uses, or tells why no key can hold them.

## Not here
- The keys, their rings and an algorithm's strength (`keys`). What a token holds (`issuance`, `verification`). The warning and the refusal of boot themselves (the package's).

## Offers
- `chosenBy` (the settings, `keys`' `accessTokenSigning`, the clock) → chosen: `sign` and `verify` with the choice made, and the further algorithms taken at the time it is asked, which each start warns of; or refused, with the setting and the reason.

## Invariants
- With no `access-token-alg`, nothing is named to `keys`: the default ring signs and verifies.
- With one, it alone signs, and a token is taken only by a key of it or of a further algorithm before that one's `expires-at`, whichever ring holds the key: the default ring's other keys, its past ones too, verify none.
- A further algorithm's time is judged at each token, not at boot, and nothing is allowed past it.
- Refused: an `access-token-alg` no current key signs with; a further algorithm no key written has, its time past or not, so whether boot is refused never hangs on the clock; an algorithm named twice; further algorithms without `access-token-alg`. A reason names settings, never their values.

## Depends on
- `keys` (types).
