# answering

Internal module of `webauthn-login`: the acr its tokens carry.

## Responsibilities
- Reads the `acr_values` a request asks and tells the acr a token of some amr carries, and tells `acr` the amr sets the grant's tokens can carry.

## Not here
- The table, and which acr an amr meets: `acr`. The amr of a login: `grant` and `evidence`.

## Offers
- `askingIn` (the build context), and `askingWith` (`acr`, or none), → the asking: from a request's members, a function from the token's amr to its acr, or `mistyped`.
- `grantAmrIn` (the build context) → the contribution to `acr`'s `grantAmr`.
- `answeringTakes` (the section) → what it takes: `acr` where `acr-values` is on.

## Invariants
- What is answered, and what is mistyped, is the package's (its card). With `acr-values` off, nothing is read, answered or told `acr`.

## Depends on
- `acr`, `grants`, `kernel` (the build context); the package's contract and section
