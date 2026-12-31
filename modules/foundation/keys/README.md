# keys

## Responsibilities
- Reads the provider's signing key rings at boot, signs and verifies with them, and publishes their public key set (JWKS).

## Not here
- The meaning of what is signed. Reading another party's public keys (`public-keys`).

## Offers
- `keys`: sign claims under a `typ` (adding the `kid`), and verify a token, answering valid with frozen claims or why not (`malformed`, `typ`, `kid_unknown`, `kid_expired`, `signature`). Either refuses the access token type (`at+jwt` in any case, `application/` and media type parameters too) as the caller's TypeError.
- `keys`' algorithms: the one the default ring signs with (`algorithm`) and whether that is asymmetric (`asymmetric`), the one its next key will (`nextAlgorithm`, none without a next key), and every ring's (`algorithms`).
- Signing and verifying name an algorithm or none: `sign` one, whose current key signs; `verify` a list, whose keys alone verify, whichever ring holds them. With none named, the default ring alone does both.
- `accessTokenSigning`: sign claims as an access token (`at+jwt`, adding the `kid`) and verify one, under the rings, names and answers of `keys`, and tell the algorithms of every key written (`writtenAlgorithms`): the one way to either, taken by the module `tokens` alone (any other taking it refuses boot; it binds the modules of a trusted composition, not code that imports `keys` itself), and imported by `tokens` alone, as the manifest's `takenBy` declares.
- The path of the public key set (`keySetPath`), a route contributed to `http` that answers its listed origins.
- `secretBytes` (exactly or at least n): the setting of a secret's bytes every module takes, strict base64 of at least 8 byte values, never a `REPLACE-` sample; a refusal never names the value.
- `bearerToken` (at least n): the setting of a bearer token sent to an outside party, an RFC 6750 b64token of at least n bytes and 8 byte values of key material however read (as written, hex or base64), never a `REPLACE-` sample; a refusal never names the value.
- Operator section: `signing` (`kid`, `alg`, and a PKCS8 PEM `private-key`, or for HS256 a `secret`, its bytes the HMAC key as `secret-encoding` reads them: `hex`, `base64` or `utf8`, the text's own; unset, hex where the value is whole bytes of hex, else base64), `next` (`kid`, `alg`, `public-key`), `previous` (`kid`, `alg`, `public-key`, `expires-at`), `jwks-cache` (1m–1d, default `5m`: how long verifiers may cache the set).
- Operator section, beside the default ring above: `rings.<name>`, further ones, each with one `alg`, never HS256, for its `signing`, `next` and `previous`.
- `./testing`: `keysConfig`, a test configuration builder, with an RS256 signing key, one RSA key a process makes once, unless a test sets one.

## Deprecated
- `publicJwk`, `publicPem`, `publicMembers`, `thumbprint`, `verifiesUnder`, `verifyAlgorithms`, `isVerifyAlgorithm`, `isCanonicalJws`, and the types `Jwk`, `PemForm` and `VerifyAlgorithm`: `public-keys`', still exported here; take them from it. A later release removes them.

## Invariants
- Key material has no default; a missing or unreadable key, or one not of its `alg`'s kind, refuses boot.
- A signing `private-key` not written as PEM is refused by the section, before it is read; the fragment's `REPLACE-` placeholder, written as PEM, is refused when read, as no key, the refusal naming it.
- EdDSA takes Ed25519, ES256 takes P-256, ES384 takes P-384, RS256 takes RSA of 2048 bits or more, and ML-DSA-44, -65 and -87 (RFC 9964) each take their own set; an HMAC secret is 32 bytes or more.
- A `signing` key of EdDSA or ES256, curves being withdrawn from signing, warns `keys.signing_algorithm_deprecated` at every start, with the algorithm's name alone; a `next`, `previous` or further ring's key does not.
- A previous or next key is the provider's own: a private PEM is taken too, and only its public half is used. The next key is published and verifies, but never signs, so verifiers hold it before it signs.
- A `kid` is 1–128 of letters, digits and `. _ ~ -`, unique in all rings; no two current signing keys share an algorithm. Either fault refuses boot.
- A key verifies by its own algorithm, never the header's: one of an algorithm the caller does not name is `kid_unknown`, the default ring's past keys too.
- A token not in its one form (`public-keys`' `isCanonicalJws`) is `malformed`; any other is verified by the key its `kid` names, after its `typ`, and refused once that key's `expires-at` is reached.
- A payload the key signed that is no JSON is answered as a bad signature.
- The published set holds public members alone, of unexpired keys; with nothing to publish, it answers 404 `no-store`.
- The set carries a strong ETag, answers 304 to it, and is cached `jwks-cache`; the operator publishes `next` at least that long before it signs.
- Internal modules `secret` (secret settings), `signing` (the provider's key rings) and `jwks` (the public key set).
- `accessTokenSigning`'s `takenBy` is a composition rule, held by the kernel at assembly and by the guard on shipped imports (imported only by the packages named), not a runtime defence: an access token is made only through `tokens`, so none skips its issuance policies, revocation and subject check.

## Depends on
- `kernel`, `http`, `public-keys`

## Vocabulary
- key ring: the current signing key, the next key, and past verification keys still within their expiry. The default ring is the one used where no algorithm is named.
- claim / `typ`: the content and type of a JWT being signed, owned by the side that asks for the signature.
