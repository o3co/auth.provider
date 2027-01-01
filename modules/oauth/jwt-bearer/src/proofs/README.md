# proofs

Internal module of `jwt-bearer`: the JWTs a trusted issuer's signers sign for another module, which are no assertions.

## Responsibilities
- Reads the types modules declare for their proofs (`signerProofTypes`), and tells an assertion that has one.
- Checks a proof for the module that takes it (`signerProofs`), and names its signer and the subject linked to it.

## Not here
- What a proof says, what it is for, and using it once: the module that takes it. Refusing it as an assertion (`granting`). Reading the signer (`assertion`) and its keys (the package's `signers`).

## Offers
- `proofTypesIn` (the build context) → whether an assertion's header names a declared type, or the refusals of boot.
- `signerProofsIn` (the build context) → the package's `signerProofs`; `signerProofsWith`, the same from its parts.

## Invariants
- Types are compared as `external-jwt`'s `typOf` reads them: without case, parameters, the space around them or `application/`. One is read unverified only to refuse.
- Boot is refused on a declared type that is empty, a plain JWT's (`JWT`), an access token's (`at+jwt`) or an ID-JAG's, and on one declared twice: the grant would take none of its own.
- A proof is checked only for a declared type, another throwing a TypeError, as a longest life that is no number above 0 does: what is verified here, the grant never takes.
- Signers can prove where their entry is `linked`, is of the `rfc7523` profile, and has its keys contributed, each signer's own (`perSigner`) or named by its thumbprint.
- A proof is held to its entry's algorithms, lifetime, skew and conditions, to its linked subject and that subject's `sessions` boundary by the section's skew, as an assertion is, and to more: the type asked, the caller's lifetime where shorter, this server's issuer as its one audience, and an `iat`. Its `jti` is not read, and nothing is written.
- With `holds`, only the keys it takes can verify, and none taken is a refusal, never all.
- An entry's `client` binds no proof, and its `sender-proves-signer-key` asks nothing of one: whoever takes a proof binds it to its client and sender itself.
- A refusal before the signature holds is `untrusted signer`, as an assertion's.
- Keys are asked anew for each proof, and for none of another type than the one asked.

## Depends on
- `external-jwt`, `issuer`, `kernel` (the build context), `subject-revocation`; the package's contract, `signers`, `assertion`, `conditions`, `id-jag` (its type), `issuers` and `policy`
