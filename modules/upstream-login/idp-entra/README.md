# idp-entra

## Responsibilities
- Contributes the IdP type `entra` to `upstreams`: the work accounts of one Microsoft Entra ID tenant, at that tenant's own endpoints, reached through `outbound`.
- Builds the authorization request.
- Exchanges the code, the client proving itself with an assertion its certificate's key signs (internal module `client-assertion`), and checks the id_token through `external-jwt`.
- Names the user by the tenant and the directory's object ID.
- Builds the URL that ends the upstream session.

## Not here
- The login's round trip, its transaction, whether a login is fresh enough, what its amr counts as, and the local user (`federation`).
- Where requests may go (`outbound`). The rules of JWT checks and fetching key sets (`external-jwt`). Keeping upstream tokens.
- Refreshing tokens, delegated access, a logout Entra starts, and personal Microsoft accounts: none is offered.

## Offers
- Composition definition only (the IdP type `entra`)
- IdP settings (under `federation`'s `idps.<name>`): `tenants` (one tenant ID), `client-id`, `certificate` (PEM), `private-key` (PKCS8 PEM; these three well-formed text), `client-assertion-alg` (`PS256`), `client-assertion-lifetime` (5m–10m, default `5m`), `authority` (an origin, default `https://login.microsoftonline.com`), `algorithms` (`external-jwt`'s `algorithmsSetting`, default RS256), `clock-skew` (0s–5m, default `30s`)

## Invariants
- `tenants` holds one GUID, read in any case. Boot is refused for none, for a second, and for the tenant of personal accounts, a constant of Microsoft's.
- Every endpoint, the issuer and the key set are under `authority` and the tenant; nothing is discovered. The issuer is `<authority>/<tenant>/v2.0` exactly.
- Boot is refused, at `authority`, unless it is an origin over https, or plain http at a loopback name (`url-setting`), and where `outbound`'s destination policy refuses it with its host alone (`outbound.refusals`).
- Boot is refused, at `certificate` or `private-key`, for what the assertion cannot be signed with (`src/client-assertion/`'s card), naming no value; never for the certificate's dates.
- Every request goes through `outbound`, narrowed to the authority's host.
- The assertion's audience is the token endpoint, the only place it goes. No client secret is taken.
- A callback without `iss` is taken, as Entra sends none; one naming another issuer than the tenant's is refused before its code is used.
- The id_token is checked by `upstream-client`'s reader under `algorithms`, the tenant's issuer, the client as its one audience, the login's nonce and `clock-skew`, against that tenant's key set alone.
- A login is refused, and logged as `idp-entra.login_refused` (warn) with the IdP's name and one reason, where the checked id_token's `tid` or `oid` is no GUID (`directory_id`), its `tid` is not the tenant (`tenant`), it gives no `auth_time` (`auth_time`), or its `amr` is no list of texts (`amr`). No value is logged.
- The upstream subject is `<tid>:<oid>`, both in lowercase. It is what ledgers and links hold, so its form never changes. `sub` names no one: Entra makes it for one app registration.
- `email`, `preferred_username` and `upn` are never read: a tenant's administrators can set them to anyone's. The profile is `name` alone.
- The upstream amr is Entra's own, as it spells it.
- The request asks for `openid profile`. A browser's `prompt=login` and max age are passed on as `prompt` and `max_age`.
- The login hands on the access token, its type, lifetime and scope (the asked scope where none is said), and the checked id_token.
- The session ends at the tenant's logout endpoint, with the id_token hint, return URI, state and client ID.
- An upstream that cannot be reached is unavailable. Anything else that fails refuses, without the library's or Entra's text.

## Depends on
- `kernel`, `upstreams`, `upstream-client`, `outbound`, `outbound-policy`, `external-jwt`, `url-setting`

## Vocabulary
- tenant: one organization's directory in Entra, known by its tenant ID (`tid`).
- object ID (`oid`): a user's ID in one tenant's directory, the same for every app there.
