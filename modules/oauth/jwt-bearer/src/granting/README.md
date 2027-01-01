# granting

Internal module of `jwt-bearer`: the grant itself, once boot has checked what it is built from.

## Responsibilities
- Turns an assertion into a token: sorts it by type, sends a delegated issuer's to its delegate, verifies the rest against the trusted issuers, binds it to its client, holds it to its conditions, resolves its subject, and issues once its single use is spent.
- Identifies the client of a request naming none, where an entry has a `client`.

## Not here
- The boot checks and the refusals they make: the package's (`module.ts`). Reading the issuers and their keys (`issuers`), an assertion's signature and claims (`assertion`), an ID-JAG's rules (`id-jag`), a delegate's answer (`delegated`), an entry's conditions (`conditions`), which types are proofs (`proofs`), whose keys a request proves (`sender`), how long a spent `jti` is kept (`policy`).

## Offers
- `grantingWith` (the issuer, the entries, the trusted issuers, their ledgers, the delegates, what tells a proof, what tells a sender, the store of spent assertions, the revocation boundaries, the clock skew, the linked subjects' resolver if one, the clock, the log) → the grant, its type left to the package.

## Invariants
- What an assertion becomes, and each refusal on the way: the package's card.
- The `sessions` boundary is widened by the section's `clock-skew`, not an issuer's own, as an issuer's clock may run so far ahead. An assertion is made at its `iat`, never later than now. A token's standing time is that less the same skew, or a delegate's earlier one, so both compare alike, as `clock-skew` is whole seconds.
- Where its entry asks, a request proving no key of an assertion's signer is refused (`sender`), right after the client is bound and before conditions, subject, boundary and `jti`, leaving the assertion usable. For a request naming no client, `identify` has asked the conditions and the subject by then, as its binding is read after.
- An assertion's `jti` is once only: spent in its issuer's ledger where one is contributed, else through the store interface, by a hash of the `iss` as sent and the `jti`, unless spent already. In the store, a self-issued signer's assertions are spent apart from its issuer's own; a ledger keeps them apart only where it is told the `iss`, and one that is not counts both as one, which refuses more and never lets a reuse through.
- Signers under one `iss` share one space of `jti`, in the store and in a ledger, each with its own keys or not: each `jti` is unique across all of them, 128 bits or more at random. A signer that can guess another's next `jti` can use it up first, refusing that assertion, never letting one be used twice.
- A ledger is asked with the `iss` and `jti` as sent, the `exp`, and the time it must stay used until (`policy`'s, set by no setting). A throw, or an answer neither `first` nor `replayed`, is unavailable, issuing nothing; the store is never written or read for that issuer, so a ledger out never falls back to it. One whose answer is lost may stay used: the client signs another.
- A spend is read at its boundary by the package's `spentAt`: any throw but Unavailable, and any answer the ledger or the delegate does not give, is Unavailable.

## Depends on
- `client-allowance`, `grants`, `kernel` (the log), `subject-revocation` (the boundaries); the package's contract, `spentAt` and the internal modules named above.
