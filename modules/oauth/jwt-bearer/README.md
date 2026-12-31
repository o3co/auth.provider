# jwt-bearer

## Responsibilities
- Contributes the grant by JWT assertion.
- Internal modules, each as its own card says: `issuers`, `assertion`, `delegated`, `conditions`, `policy`, `clientless`, `id-jag`, `proofs` and `granting`.

## Not here
- Client authentication (`token-endpoint`).

## Offers
- Composition definition (`./module`, grant type `jwtBearerGrantType`; the grant takes its audience from the request, and identifies the client of a request naming none where an entry has a `client`, as `clientless` tells it), and its contract (`.`), naming the signing algorithms taken by default (`algorithms`, one for each kind of key but ML-DSA's) and every one there is to take (`takenAlgorithms`).
- Extension point `signerKeys`, one per issuer: the keys of the signer an assertion names (its subject and `kid`) with the algorithms they take, or none; it throws Unavailable when it cannot tell, and is asked anew for each assertion. One answering each signer's own keys alone declares `perSigner`; an answer whose keys are all in hardware says `hardware`, which the grant does not read.
- Extension point `linkedSubjects`: the subject a linked issuer's verified signer stands for, by the IdP name and the signer's subject, or none; it throws Unavailable when it cannot tell. Contract `linkedIssuers`: each linked issuer with its IdP name (`upstream`), for the module declaring the names.
- Extension point `signerProofTypes`: the header `typ` of the JWTs another module takes from these signers as its own proofs. The grant refuses each as an unknown signer's.
- `signerProofs`: checks such a proof, and answers its issuer, signer, linked subject, `hardware` and claims, using nothing up; and tells at boot whether an issuer's signers can prove (`proofs`).
- Store interface for spent assertions, `spentAssertions`: save a name for a lifetime, answering `created` or `exists`. Needs (`spentAssertionsNeeds`): never evicted, survives a crash and a failover (losing one lets an assertion be reused). Its contract test `spentAssertionsContract` (`./testing`).
- Extension point `jtiLedgers`, one per issuer: a ledger shared with whatever else accepts that issuer's assertions, using one up by its `jti` as sent (`first` or `replayed`), in place of the store; it throws Unavailable when it cannot tell. Its contract test `jtiLedgerContract` and a ledger in memory `memoryJtiLedger` (`./testing`).
- Extension point `delegatedAssertions`: a delegated issuer's assertions, checked and used up by another module by its own rules (`delegated`). Client metadata section `jwt-bearer` (`delegated`).
- Operator section (`jwtBearerConfig` in `./testing`):
  - `issuers`, the trusted issuers, each entry as the internal module `issuers` reads it. `delegated-issuers`, as `issuers` reads them.
  - `max-assertion-lifetime` (`1s` to `1d`, default `1h`): how far ahead its `exp` may be when taken, and its `exp` − `iat`, as `external-jwt` holds a longest lifetime. `clock-skew` (`0s` to `5m`, default `30s`): set it no lower than the issuers' real clock drift, as narrowing it can admit an assertion a wider skew refused at a revocation. Each in whole seconds with its unit, narrowed by an entry alone.

## Invariants
- Issued tokens do not outlive the assertion's expiry: one with less than a second left when its `jti` would be used up is `expired`, the `jti` left unused, and a token with less than a second left once signed is refused by `tokens`, also `expired`.
- Boot is refused on an entry `issuers` cannot read as a trusted issuer, as its card says, each at its place (`jwt-bearer.issuers.<i>`), never by its value; on a linked issuer with no contribution at `linkedSubjects` (users is not composed), and on two or more, naming them.
- `as-is`: the token is for the signer's subject. `linked`: for the subject `linkedSubjects` resolves (`upstream`, the signer's subject) to, asked once the assertion is verified and its conditions hold, before the `sessions` boundary and the `jti`; none is a refusal (unknown subject) and leaves the assertion usable.
- A refusal's reason is told in this grant's own words. Keys or subjects that cannot be told make the grant unavailable, using up no `jti`.
- Usable only when the client explicitly allows it, and bound both ways to an entry's `client` (`clientless`; a proof, only where its caller names a client) whether the request names it or none: once verified, an assertion for another client is `assertion is for another client`, told before its conditions are asked, using up no `jti`; a delegated issuer's too, its delegate never asked.
- The audience asked (`grants`' `target`, after the scope) narrows the token within what the client may be issued and its issuer's ceiling; it is asked before the `sessions` boundary and the `jti` is written, so a refusal leaves the assertion usable.
- An assertion made at or before its subject's `sessions` boundary, widened by the section's `clock-skew`, gets no token and leaves its `jti` unused; one without `iat` counts as made before any boundary. The token stands from its making less that skew, or from a delegate's earlier standing time (`granting`).
- An assertion's `jti` is once only, spent in its issuer's ledger or the store, as `granting`'s card says.
- The token is issued through `tokens`' issuance policies, without a session. They are asked before the `jti` is written, so a refusal leaves the assertion usable, and again when issuing.

## Deprecated
- An issuer's `public-key` written as a certificate (`CERTIFICATE`): its key is taken, nothing of the certificate checked (its validity, issuer, chain), and every start warns `jwt-bearer.certificate_key` at its place. A later release refuses boot for it. Write the key's `PUBLIC KEY` PEM instead (`openssl x509 -pubkey -noout`).

## Data
- Spent assertions, through the store interface (a wiring keeps them) or an issuer's ledger, by name as the invariants say. The lifetime is a relative value, as the store judges it by its own clock: until `policy`'s time. Only well-formed `jti` strings (without lone surrogates) are accepted.

## Depends on
- `kernel`, `http` (the public origin), `grants`, `client-allowance`, `clients`, `token-endpoint`, `issuer`, `external-jwt`, `outbound`, `host-entries`, `public-keys`, `subject-revocation`, `sender-binding` (where an entry takes the ID-JAG profile), `resource-indicators` (the form of an ID-JAG's `resource`), and `users`, through its internal modules `assertion` and `delegated`
