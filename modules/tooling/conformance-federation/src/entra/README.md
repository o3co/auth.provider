# entra (internal)

## Responsibilities
- Owns the scenes of a login through Entra, one tenant's: its users known by object ID alone, the client's assertion, what an id_token must say, a second factor taken on Entra's word, the logout there, and the settings boot refuses.
- Scripts the fake Entra they log in at (`test/entra.ts`): two tenants, a key set each, one key in both; it takes the client by a registered certificate's assertion alone, each once, sends no `iss`, and says when and how the user logged in.

## Not here
- The other upstreams' scenes and fakes, the scene's browser: the area's `test`. The set-up of an Entra IdP: the area's `new.ts`.

## Invariants
- The scenes run only where the target has Entra's type (`entraIdp`).
