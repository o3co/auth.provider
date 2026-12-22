# transport

Internal module of `outbound`: carrying one request, admitted by the policy, to its destination and its answer back: direct, or through the proxy's tunnel.

## Responsibilities
- Resolves the destination's name once, connects only to an address the policy checked (or tunnels through the proxy), sends the request, and reads the answer under one deadline.

## Not here
- Whether a URL and its addresses are admitted, and the limits: `outbound-policy`. Counting requests and lookups, reading the section, and warnings at start: the package's. TLS options: `tls`. A credential's header: `credential`. What a caller sees of a request: the package's card.

## Offers
- `send` (the request, the policy's admission and limits, a resolver, a route if a proxy is set, the processes TLS is made in if apart) → the answer, or a refusal or a failure the package throws as unavailable.
- `Resolver`, `Lookup`, `systemLookup` (the system's lookup in this process), `Route` (the proxy, how its name resolves, its authorization, the hosts left direct), and `decided` (the headers outbound alone sets).

## Invariants
- A TLS connection through the proxy's tunnel, open as its request takes it (a direct one still connects then), goes to the request on a stream of its own: the destination's records waiting unread, its handshake's answer too, are TLS's to read, never bytes node refuses an open connection for. Once its answer is read, or it is given up, the connection is let go, whether or not the destination ends its side.

- Given processes (`tls-process`), the destination's TLS is made in one of them, never here: this process connects or opens the tunnel first, so a destination that takes no connection holds no process, then hands the socket over, and keeps HTTP, the credential and the deadline, whose end ends the process. None free, none started, or one ended on its own is `busy`. The process is seen to end before the answer is given, the deadline aside, so the next request finds its place.

## Depends on
- `outbound-policy` (admission, refusals, limits), `tls`, `tls-process`, the package's contract (unavailable and its failure); node's `dns`, `http`, `https`, `net`, `stream` and `tls`
