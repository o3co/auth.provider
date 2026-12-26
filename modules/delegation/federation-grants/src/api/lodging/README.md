# lodging

Internal module of `api`: a grant lodged, and a grant renewed.

## Responsibilities
- Lodges a pending grant with its first intent, and renews a grant with a new one: each read from the body, counted against the client's lodgings, written, and answered with the link a browser opens to connect.

## Not here
- Who owns a grant, its boundary and end: `routing`. The browser half: `intents`. The route's body: `body.ts`.

## Offers
- `lodgingWith` (the api's common parts) → `lodge`, `reauthorize`.

## Invariants
- An intent's return URI is one the client lists; its scopes lie within the connection's, `openid` among them, and `offline_access` where the connection asks it.
- Lodgings and renewals are counted together per client, whatever subject they name; past the pair's cap, the intents that end first are pushed out, and end.
- A grant lodged is kept its connection time (`connect-lifetime`) and as long again: for a callback still waiting on the upstream (one `outbound` deadline, 1m at most, fits in the shortest) and a status asked after the browser's return. A connection keeps it longer, as `intents` writes it; a revocation, no longer (`retention`).
- So what one client keeps never connected is at most `lodges` × (2 × `connect-lifetime` ÷ `lodge-window` + 1) grants, a window counted from its first lodge; each at most six times one request body (`http-server`'s 64 KiB), as JSON escapes a control character: 1,260 grants, about 470 MiB, at the defaults. Raising `lodges` raises it.
- A lodging for a subject erased here (the grant store answers `erased`) is `403 access_denied` (`subject_unknown`), keeping nothing, audited as `request.denied` without the subject (`withheld` `erased`); a pending pair's add refused so is logged (`federation-grants.pending_failed`, with the store's answer) and passed.

## Depends on
- `clients`, `http`; `grant`, `body.ts`, the api's common parts.
