# notices

Internal module of `rp-logout`: back-channel notices that a session closed.

## Responsibilities
- Keeps a notice for each client a closing session holds, and sends each a logout token until it is settled, too old or over its client's share, a failed try not tried again until a `sweep-interval` after it was last due, or made.

## Not here
- Which clients a session holds (written by the package on each redemption). When a session closes (`session`).

## Offers
- `noticesFrom` (the build context) → `closing` (a session → its entries, once each body and entry is kept, and the notices kept nowhere, their subject erased), `deliver` (entries → one try each), `tellOnce` (notices kept nowhere → one try each, throwing `NoticeUnsent`, naming the clients and no subject, where a try would be again) and `sweep` (one try at every entry, then every 0.19 notice, whose wait is over).

## Invariants
- The logout token is signed by `keys` under `logout+jwt`, with the algorithm of the client's ID tokens, asked of `oidc`'s `idTokenAlgOf` at each try (OpenID Connect Back-Channel Logout 1.0 §2.6); with `iss`, `sub`, `aud` (the client), `iat`, `exp` the package's `logout-token-lifetime` on, the notice's `jti` (the same on every try, so a client can tell a repeat), the back-channel logout event, and `sid` unless the client said no (OpenID Connect Back-Channel Logout 1.0 §2.4).
- Each host sweeps the kept notices every `sweep-interval`, logging how many it keeps; a notice whose try failed is not tried again until a `sweep-interval` after it was last due, or made, whichever host tried it, a late sweep trying it at once (Back-Channel Logout 1.0 §2.5); a session's close waits for no client, but for an erased subject's, tried once and awaited (below).
- It is posted as a form through `outbound`, which follows no redirect. A 2xx settles it; 408, 429, 5xx or a failure to reach the client keeps it, while its client is within its share (below); a destination `outbound` refuses or any other status settles it, logged.
- A client gone or without a back-channel URL settles it.
- An entry is tried from its body, read back only where it hashes to the entry's id; settled, the body goes, then the entry. An entry whose body is gone (settled, erased or ended) is done, nothing sent; a body that does not read, or is past its time, is removed and the entry done, logged; one whose wait is not over is passed. A sweep tries the entries, then the 0.19 notices, a notice kept again in it not again.
- A try of an entry that fails on the client's side replaces the entry with one holding the next wait, kept before the old one goes, the body unchanged; one of a 0.19 notice moves it to a body and an entry holding the next wait, so nothing is written to the 0.19 notices. The drain's move keeps a 0.19 notice's own wait. Two tries of one notice at once deliver it twice with one `jti`.
- A close of an erased subject keeps nothing, its one try logged as `rp-logout.notice_unkept`, naming the client alone (`told`: whether it was taken); a close retried after `NoticeUnsent` tells every client again, each with a new `jti`.
- An entry is tried once a sweep: one replaced and met again in the same pass is passed over. A body that hashes to its id in a format this host does not know is left alone, its try counted failed, for a newer host or its own end.
- A notice is counted through `share` at its first failure that is the client's (its 408, 429 or 5xx, or no answer from it but for `outbound`'s own load), once its wait is kept: its entry replaced, or the 0.19 notice moved. Tried one at a time, it is counted once; two tries of it at once (a close's delivery and another host's sweep, or the drain's move and a sweep) may each count it, so a client's notices may be given up before its share is full.
- A notice the count answers `over` is given up: its body removed, then logged with the client (`rp-logout.notice_over_share`), then its entry done. One it answers `uncounted` stays, carrying its wait, never counted after; so does one whose count throws, or whose body cannot be removed, its try counted failed.
- A counted notice waits at most `notify-within` from its count, so one client keeps waiting at most as many counted notices as `share` answers `within` in a span of `notify-within` (its card).
- A notice that already carries a wait is not counted: a 0.19 notice a host tried before, moved by a try or by the drain.
- A failure on this side (the client unread, the token unsigned, `outbound` busy), or a wait the store cannot keep, leaves an entry, or a 0.19 notice, as it was, uncounted, tried at the next sweep, beside any replacement the store wrote before it failed: one holding the next wait, never counted itself, the notice counted at the old one's next failure that is the client's.

## Depends on
- `clients`, `issuer`, `keys`, `oidc`, `outbound`, `session` (the session's type); the package's store interfaces, section, `registration`, `notice-body` and `share`
