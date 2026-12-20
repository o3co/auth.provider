# notices

Internal module of `rp-logout`: back-channel notices that a session closed.

## Responsibilities
- Keeps a notice for each client a closing session holds, and sends each a logout token until it is settled or too old, a failed try not tried again until a `sweep-interval` after it was last due, or made.

## Not here
- Which clients a session holds (written by the package on each redemption). When a session closes (`session`).

## Offers
- `noticesFrom` (the build context) → `closing` (a session → its notices, once all are written), `deliver` (notices → one try each) and `sweep` (one try at every kept notice whose wait is over).

## Invariants
- A notice is counted at most once, through `rateLimit` in a window of `notify-within`, at its first failure that is the client's (its 408, 429 or 5xx, or no answer from it but for `outbound`'s own load) once its wait is kept. Past `notices-per-client`, so twice that at most across a window's edge, it is given up and logged with the client (`rp-logout.notice_over_share`). A count that cannot be made leaves it kept.
- A failure on this side (the client unread, the token unsigned, `outbound` busy), or a wait the store cannot keep, leaves a notice as it was, uncounted, tried at the next sweep.
- The count is not replicated: a failover may start a client's share afresh once, the queue's own cap still holding.

## Depends on
- `clients`, `issuer`, `keys`, `outbound`, `rate-limit` (`rateLimit`), `session` (the session's type); the package's store interfaces, section and `registration`
