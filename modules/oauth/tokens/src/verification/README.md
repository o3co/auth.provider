# verification

Internal module of `tokens`: an access token read back, for everything but its revocation.

## Responsibilities
- Reads a compact token into its grant, times, token type and binding, once its signature holds, and refuses any that `tokens` never issues.

## Not here
- The signature and the key's expiry (`keys`' `accessTokenSigning`). Revocation, the access conditions and the subject check (the package's). What a standing claim may say (`standing`), the bounds a token is issued within (the package's limits), the rules of an added claim (`added-claims`).

## Offers
- `checkingWith` (the signing's `verify`, the binding kinds, the issuer, the clock, the added claims' reading) → a check of a token, with an allowance past its expiry: checked, with what `verifyAccess` answers and its issue time; or invalid as `signature`, `issuer`, `expired` or `shape`.
- `compactLimit`: the longest token read, 16 KiB, which the issuing holds to; `Act`, an actor chain as `act` writes it.

## Invariants
- A token over 16 KiB is `shape` before its signature is read.
- A token of another issuer is `issuer`, and one ended is `expired`, before its times and binding are judged.
- `shape` is a token whose `exp` comes before its `iat`, whose `iat` is over 60 s ahead of the clock (hosts' clocks differ), or with over a day between them; one with a claim of another shape, the standing claim among them; one with several bindings, or a binding no kind writes; and one with an actor chain over 16, counted before it is read.
- An added claim is read from the payload as signed: one reserved or outside `added-claims`' rules is `shape`, never dropped.
- The grant answered is frozen, its lists and actor chain too.

## Depends on
- `added-claims`, `keys` and `sender-binding` (types), `standing`, and the package's contract and limits.
