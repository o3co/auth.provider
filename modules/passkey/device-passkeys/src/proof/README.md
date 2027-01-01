# proof

Internal module of `device-passkeys`: the device proof, a JWT a device key signs beside a passkey.

## Responsibilities
- Checks a device proof for one use, and names the device that signed it.

## Not here
- Which signers are trusted, their keys and their subjects: `jwt-bearer`, whose `signerProofs` verifies the JWT. What a proof is worth: the module that asks.

## Offers
- `provingWith` (`signerProofs`, the section) → the check: a proof as sent and the use asked → the device, its linked subject and whether its keys are in hardware, or a refusal.
- `provingRefusals` (`signerProofs`, the issuers) → a refusal of boot for each issuer whose signers cannot prove, at its place, never by its value.
- `Device`: the issuer (`entry`), and `digest`, the SHA-256 in base64url of `JSON.stringify([entry, signer])`.

## Invariants
- The wire: header `typ` `device-passkey+jwt`; claims `iss`, `sub`, `aud`, `iat` and `exp` as `jwt-bearer` holds a proof to them, `purpose` (`login`, `registration-options`, `registration` or `removal`), `challenge` (the WebAuthn challenge beside it, as its options gave it; absent beside none) and `client_id`, read only where the use is a client's. `jti` is not read.
- A proof that is no string, or longer than 8192 characters, is `malformed`; one `jwt-bearer` refuses is `untrusted_device`, its reason not told; one that names another purpose, challenge or client is `another_use`.
- It lives at most `proof-lifetime`, or its issuer's own limit where shorter.
- It is used up nowhere: naming a challenge taken once is what makes it good once.

## Depends on
- `jwt-bearer`, `kernel` (a refusal's shape); the package's contract and section
