# proofs

Internal module of `jwt-bearer`: the JWTs a signer signs for another module, which are no assertions.

## Responsibilities
- Reads the types modules declare for their proofs (`signerProofTypes`), and tells an assertion that has one.

## Not here
- What a proof says and what it is for: the module that declares its type. Refusing the assertion (`granting`).

## Offers
- `proofTypesIn` (the build context) → whether an assertion's header names a declared type, or the refusals of boot.

## Invariants
- Types are compared as `external-jwt`'s `typOf` reads them: without case, parameters, the space around them or `application/`.
- Boot is refused on a declared type that is empty, a plain JWT's (`JWT`), an access token's (`at+jwt`) or an ID-JAG's, and on one declared twice: the grant would take none of its own.
- The header is read unverified, only to refuse: nothing is taken by it.

## Depends on
- `external-jwt`, `kernel` (the build context); the package's contract and `id-jag` (its type)
