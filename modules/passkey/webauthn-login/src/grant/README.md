# grant

Internal module of `webauthn-login`: the passkey login grant, from the assertion to the tokens.

## Responsibilities
- Turns an assertion of a discoverable passkey into an access token, and a refresh token for a client allowed one unless evidence added amr, for the passkey's holder.

## Not here
- The options route (`options`). Asking the evidence (`evidence`). Checking the ceremony and keeping challenges (`passkeys`). The token endpoint's checks before a grant runs (`token-endpoint`).

## Offers
- `passkeyGrantIn` (the build context) → the grant, taking `passkeys`' passkeys, `refresh`'s lineage, `subject-revocation`, `users`, `audit`, the issuer and the evidence's judge from the assembly.
- `passkeyGrant` (those parts, given directly) → the same grant.

## Invariants
- The order, the refusals and the amr are the package's (its card).

## Depends on
- `audit`, `client-allowance`, `grants`, `issuer`, `kernel` (the build context), `refresh`, `subject-revocation`, `users`, `passkeys`; `evidence`; the package's contract and audit events
