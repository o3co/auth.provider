# notices

Internal module of `rp-logout`: back-channel notices that a session closed.

## Responsibilities
- Keeps a notice for each client a closing session holds, and sends each a logout token until it is settled or too old, a failed try not tried again until a `sweep-interval` after it was last due, or made.

## Not here
- Which clients a session holds (written by the package on each redemption). When a session closes (`session`).

## Offers
- `noticesFrom` (the build context) → `closing` (a session → its notices, once all are written), `deliver` (notices → one try each) and `sweep` (one try at every kept notice whose wait is over).

## Invariants
- A notice that fails for the first time is kept to wait only while its client is within `notices-per-client`, counted once a notice through `rateLimit` in a window of `notify-within`, so twice that at most across a window's edge. Past it, the notice is given up and logged with the client (`rp-logout.notice_over_share`); a count that cannot be made leaves it as it was.
- The count is not replicated: a failover may start a client's share afresh once, the queue's own cap still holding.

## Depends on
- `clients`, `issuer`, `keys`, `outbound`, `rate-limit` (`rateLimit`), `session` (the session's type); the package's store interfaces, section and `registration`
