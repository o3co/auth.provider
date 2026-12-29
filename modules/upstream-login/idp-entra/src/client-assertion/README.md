# client-assertion

Internal module of `idp-entra`: the assertion by which the client proves itself to Entra, an RFC 7523 JWT whose header names a certificate.

## Responsibilities
- Reads the client's certificate and private key, and holds each to the other.
- Signs a new assertion for each token post.

## Not here
- Sending it (`upstream-client`'s `tokenPostOf`). The settings, and the audience and lifetime Entra takes (the package).

## Offers
- `assertionOf` (the client ID, audience, certificate, private key, algorithm and lifetime; a clock and randomness) → a function giving a new assertion. `assertionAlgorithms`: those it signs with.

## Invariants
- The certificate is one X.509 certificate in PEM. The key is one private key in PKCS8 PEM, RSA of 2048 bits or more, and the certificate's own. Any other is refused with `UpstreamMismatch` at `certificate` or `private-key`, naming no value.
- The certificate's dates are not judged: Entra judges them, on the certificate it was given.
- The header is `alg`, `typ` `JWT` and `x5t#S256`, the SHA-256 of the certificate's DER, a digest RFC 7515 §4.1.8 fixes, so it has no setting.
- The claims are `iss` and `sub` (the client ID), `aud` (the audience, as one string), `jti` (16 random bytes), `iat` and `nbf` (now) and `exp` (now and the lifetime), on the clock given.
- PS256 is RSASSA-PSS with SHA-256 and a salt of 32 bytes (RFC 7518 §3.5).
- Each call signs anew, with a `jti` of its own; none is held.
- Neither the key nor an assertion is logged or put in an error.

## Depends on
- `kernel` (the clock, randomness), `upstreams` (`UpstreamMismatch`), `node:crypto`
