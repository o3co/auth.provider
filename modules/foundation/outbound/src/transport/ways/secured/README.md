# secured

Internal module of `ways`: what a TLS connection waits for between its handshake and its request's first byte.

## Responsibilities
- Waits for the handshake's end and then the peer's check, and holds the connection to the request's deadline until the request is first written.

## Not here
- Making the connection, reading its chain, and what its failure is called: `ways`. What a check finds: whoever gives it.

## Offers
- `secured` (the connection as a stream saying `secureConnect`, what reads its peer's chain, the deadline's signal, the check and the monotonic deadline) → once it may carry its request; else the connection is destroyed and what ended it is thrown. `PeerCheck`, `Until`, `Held`.

## Invariants
- One set of rules for every TLS connection, however it is made: its maker gives a stream and a reader of the chain.
- Its errors are heard from the call on, to its end: none goes unheard while the peer is checked.
- The chain is read by the check alone, so none is read where no check is given; a reader that throws is the check's to judge.
- After the check, and again as the request is first written, the deadline is asked by the monotonic time given (the kernel's): past it, the connection ends (`timeout`) with nothing sent, though its timer has not yet fired.
- The time to encode and send that first write is the request's own, bounded by the size of what the caller built. It yields once to the timers first, so one held back by the check may fire; that is not what holds the deadline. Without a monotonic time, the deadline's signal alone holds it.

## Depends on
- `tls` (`PeerChain`), the package's contract (unavailable); node's `stream` (its type)
