# assertion

Internal module of `device-passkeys`: the passkey a device's user uses beside a device proof, asked for and judged.

## Responsibilities
- Asks for a passkey on a device, with user verification.
- Judges the one asserted: the subject's own, its challenge made for that device, its user verified.

## Not here
- The proof and what it names (`proof`). What a passkey so used lets its subject do, and whether the subject was revoked since it was asked for, by the time told here: `registration`, `removal`. The passkeys and their challenges: `passkeys`.

## Offers
- `assertionsIn` (the build context) → `askedOf` (a device → the options) and `judged` (the assertion, the device's proof → the passkey's `credentialId` and when it was asked for, or a refusal's reason); `assertionsOver`, the same from `passkeys`.

## Invariants
- User verification is asked for and required whatever `passkeys`' section says.
- A passkey asked for on one device is redeemed by that device alone, once: judging spends the challenge.

## Depends on
- `passkeys`, `kernel` (the build context); the package's `proof`
