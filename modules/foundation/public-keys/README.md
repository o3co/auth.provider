# public-keys

## Responsibilities
- Reads public key material from outside (PEM and JWK) by one set of rules, for every module that verifies another party's signature, and tells which algorithm a key may verify under.

## Not here
- Which outside keys a module trusts, and where it gets them (the module's). The provider's own keys and signing with them (`keys`). Checking a whole JWT: its claims, times and key choice (`external-jwt`).

## Offers
- `publicJwk`: a JWK the platform reads as a public key, kept as given.
- `publicPem`: a public key written as PEM; asked `withForm`, also whether it was written as a public key or as a certificate its key is taken out of, for a caller to tell the operator.
- `thumbprint`: a key's JWK thumbprint (RFC 7638, SHA-256): of a key read, the same whatever form it was written in; of a JWK given, from its required members as written.
- `verifiesUnder`: whether a JWK may verify, under an algorithm or any of `verifyAlgorithms`, typed as `VerifyAlgorithm`; `isVerifyAlgorithm` tells one from any other name.
- `publicMembers`: a JWK rebuilt from its type's public members alone, without reading it.
- `isCanonicalJws`: whether a compact JWS is written in its one form.
- `verifiedPayload` (a compact JWS, a public key read, one algorithm) → the payload its signature holds for, or none. It knows `verifyAlgorithms`, ML-DSA-44, -65 and -87 (RFC 9964) among them.

## Invariants
- A JWK with a private member, a `kid` that is no string, or a key member not in the one base64url form its bytes encode, is refused; so is a private PEM. So one key has one JWK.
- A key may verify only for signatures (`use`, `key_ops`) and only under an algorithm its kind and curve fit, or, for ML-DSA, the length of its `pub`.
- Of a certificate its key alone is taken: its validity, issuer and chain are unread.
- An `AKP` key names its `alg`, as RFC 9964 asks, and its `pub` is of that ML-DSA set's length, or it is no key.
- `verifiedPayload` refuses alike under every algorithm: a header whose `alg` is another, a `crit` naming anything but `b64`, a key that is private or of another kind. A `b64` that `crit` does not name is ignored. One answer differs: under a `b64` of false that `crit` names, ML-DSA gives none, and the others the segment undecoded, which is no JSON object where the caller asked `isCanonicalJws` first, as each does.
- The algorithms are asymmetric ones alone; none and shared secrets never are.
- The platform reads the key (`createPublicKey`) and verifies ML-DSA (`verify`, stable in Node, where Web Crypto's is not); `jose` verifies the rest, and makes the thumbprint.

## Depends on
- `jose`; nothing in the workspace.
