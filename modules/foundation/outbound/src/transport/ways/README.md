# ways

Internal module of `transport`: the way a request reaches its destination: directly at an address checked here, through the proxy's tunnel, or, for plain http the caller asks the proxy to carry, in absolute form to the proxy.

## Responsibilities
- Resolves the destination's name once and connects only to an address the policy checked, or reaches the proxy as the deployment's own; makes TLS to the destination, held as `secured` says.

## Not here
- The request and its answer: `transport`. Admission: `outbound-policy`. TLS options: `tls`. What a TLS connection waits for before its request: `secured`.

## Offers
- `wayOf` (the admission, a resolver, the policy, the route, TLS, the deadline's signal, the peer's check, the monotonic deadline, whether the proxy carries plain http, the processes TLS is made in if apart) → a `Way`: the agent the request goes on, where it goes, what to let go if it is never made, and what it holds apart, let go and waited on. `PeerCheck` (`secured`'s); `failedAs`, `unavailable`, `writtenAddress`.

## Invariants
- Over TLS, direct or tunnelled, the handshake ends and the peer's check, where one is given, is waited on before any byte of the request goes; at the deadline meanwhile, the connection lost, or its helper ended on its own, it ends (`timeout`, `unreachable`, `busy`).
- Given processes (`tls-process`), the destination's TLS is made in one of them, never here: this process connects or opens the tunnel first, so a destination that takes no connection holds no process, then hands the socket over, and keeps the deadline, the peer's check and HTTP. None free, none started, or one ended on its own is `busy`.
- There, the process ends with the request, at its deadline at the latest, told as for a connection here; where the way fails after the hand-over, it is seen to end before the failure is thrown, the deadline aside. Its place is held through the peer's check, a CRL's fetch among it.
- A TLS connection made here goes to its request on a stream of its own: records the peer sent after the handshake, such as TLS 1.3 session tickets, are TLS's to read, never bytes waiting unread, which node refuses an open connection for. Once its answer is read, or it is given up, the connection is let go, whether or not the peer ends its side.
- A `proxy` (an http origin alone, as the URL parser writes it, without credentials; `proxy-authorization` apart) carries every https request, but to `direct-hosts` (list internal hosts there too), by CONNECT with TLS to the destination inside. Then outbound resolves no name but the proxy's own, as one of the deployment's lookups: it checks the name and any address in the URL; the proxy checks where a name resolves. A refused tunnel is `proxy-refused`.
- Plain http, a `plain-loopback` or `plain-internal` pair's, never goes through the proxy: outbound resolves the name and checks every address itself. Signed material the caller asks the proxy to carry (outbound's CRL fetch) goes to it in absolute form (`GET http://…`, the destination its Host, `proxy-authorization` the proxy's alone), but to `direct-hosts`; the proxy resolves and checks the name, outbound only an address the URL writes; the answer is read as any other.
- For plain http taken as such a pair's (signed material too), to a host and port `plain-ipv4` names, the name is resolved to IPv4 addresses alone: every one of those is checked by the policy, the first reached, and an IPv6 one is neither checked nor reached. Other ports of the name, https to it, and plain http not taken as the pair's resolve every family.

## Vocabulary
- `proxy-refused`: the request was refused at the proxy hop, as far as the answer can tell. A CONNECT: any answer but 200, as only the proxy answers it and no tunnel was made. An absolute-form GET (a CRL's): 407, and 403 or 405 as the proxy's at best, a destination may answer them too; a 5xx stays `unreachable`, as it may be the destination's.

## Depends on
- `outbound-policy` (address checks), `secured`, `tls`, `tls-process`, the package's contract (unavailable and its failure), `transport`'s types; node's `http`, `https`, `net`, `stream` and `tls`
