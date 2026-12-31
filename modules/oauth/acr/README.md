# acr

## Responsibilities
- Holds the acr table: the operator's, and the entries modules offer by themselves.
- Answers, for the acr a request asks for, which ones the table knows and which one a session's amr meet.
- Checks at boot that a declared way of logging in, or a grant, can meet every acr in the table.
- Names the offered acr among `issuer`'s metadata items.

## Not here
- The authorization endpoint's decisions, and where to send the browser when unmet: `authorize`.
- What each amr value means: the giving side's.
- Which amr a login can produce: `login-gates`; a grant's tokens, the grant.

## Offers
- `acr`: the known acr among the request's `acr_values`, in the order asked; the first of given acr the amr meet; and the current acr, the first known, in the table's order, they meet.
- Extension point `acrEntries`: table entries, an acr and the amr sets that meet it, keyed by acr; `isAmrSets` is the rule they follow.
- Extension point `grantAmr`: the amr sets a grant's tokens can carry, one a kind of token, keyed by grant type; an empty one counts as none, and a grant with none as not contributing.
- Contribution to `issuer`'s metadata: `acr_values_supported`, the known acr: the operator's table in its order, then the entries; left out when empty.
- Operator section: `values`, each acr and the amr sets that meet it, each set and each list non-empty; default empty.
- `./testing`: `acrConfig`, a test configuration builder.

## Deprecated
- `amrSetsShape`: the schema behind `isAmrSets`; use `isAmrSets`. A later release removes it.

## Invariants
- An acr is met by every amr of any one of its sets.
- The first acr asked that is met wins; acr have no order of strength.
- An acr is known only by its exact name as an own entry of the table, and only where a declared way of logging in can meet it.
- An acr only a grant can meet is neither known, current nor in the metadata, so no login is sent to a step-up that cannot end; amr meet it by its name alone, as a grant passes it.
- The operator's table wins over an entry offered for the same acr.
- The table's order is the operator's written order, but a name that reads as an integer (`0`, `1`, `2`) comes first, ascending, as the configuration is read as an object. A table of two entries or more holding one warns at every start, `acr.values_order` with those names: any other name (`loa-1`) keeps its written order. Every acr answered is one the session meets, so the order never answers one stronger.
- An offered entry's sets follow the operator's rule; boot is refused for any other.
- Boot is refused when an acr in the table has no set the declared ways of logging in can meet between them, or one grant set holds whole: a configured one at `acr.values.<acr>`, never in the text; an offered one, a module's own name, by that name.

## Data
- The table, read once at boot; nothing is stored.

## Depends on
- `kernel`, `login-gates`, `issuer`

## Vocabulary
- table: for each acr, the amr sets that meet it.
