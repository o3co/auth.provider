# evidence

Internal module of `webauthn-login`: what a request proves beside its assertion.

## Responsibilities
- Asks the contributed evidence (`passkeyEvidence`) whose member the request has, and in module order, joins their answers into the amr added, or the first refusal, leaving the later unasked.

## Not here
- What evidence means and how it is checked: its contributor. When it is asked, the amr of the login and its refresh family (`grant`).

## Offers
- `evidenceIn` (the build context) → the judge, over the evidence the assembly's modules contribute.

## Invariants
- Evidence whose member the request lacks is not asked; one sent as `null` is.
- Each value added is among its evidence's `adds`, and is answered once; another, or an answer of no known kind, throws a TypeError.
- Boot is refused on evidence of a member the grant reads (`assertion`, `scope`, `acr_values`), and on one whose `adds` is empty or holds `pop`.

## Depends on
- `grants`, `kernel` (the build context); the package's contract
