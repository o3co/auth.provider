# share

Internal module of `rp-logout`: a client's share of the notices kept waiting, counted through `rate-limit`.

## Responsibilities
- Counts a client's notice against `notices-per-client` in windows `rate-limit` keeps, and answers whether it is over the client's share.

## Not here
- Which notice is counted, when, and what is done with one over its client's share or uncounted (`notices`). How a window is counted and kept (`rate-limit`).

## Offers
- `shareFrom` (the build context, taking `rate-limit` and the section's `notify-within` and `notices-per-client`) and `shareWith` (`rateLimit`'s `hit`, `notify-within`, `notices-per-client`) → a count: a client → `over` where the notice counted now is over the client's share, `within`, or `uncounted` where `rate-limit` is unavailable. What `rate-limit` refuses is thrown.

## Invariants
- The share is counted by client in a window of `notify-within`, under `rp-logout.waiting`; where that is longer than `rate-limit`'s `windowCeilingMs` (a day), in each of its fewest equal parts within it, under `rp-logout.waiting-part`, each taking its part of `notices-per-client`, rounded up.
- A window starts at its first count and is never extended (`rate-limit`'s card), so a span of `notify-within` meets at most one window more than its parts: within it, at most twice `notices-per-client` counts answer `within`, or one more than the parts where that is more.
- A setting changed without moving `notify-within` across a day leaves each running window at its first length, its counts judged by the new limit, until it ends.
- A 0.19.4 host counts the whole of `notify-within` under `rp-logout.waiting`: at a day or less, both count one share; longer, each its own.
- The count is kept in `rateLimit`'s windows, which are not replicated: a failover, or `notify-within` moved across a day, may start a client's share afresh once, the queue's own cap still holding.

## Depends on
- `rate-limit` (`rateLimit`, `RateLimit`, `windowCeilingMs`); `kernel` (the build context, `isUnavailable`); the package's section
