# tls-process

Internal module of `outbound`: a TLS connection made in a helper process of its own, ended with it, so the handshake a peer sends is never this process's to work through.

## Responsibilities
- Starts one helper process per connection, hands it the connected socket, and carries the connection's plaintext as a stream.
- Ends the helper with the stream, and holds its place until its confirmed end.

## Not here
- Which connections are made here, connecting, the proxy's tunnel, the peer's check and the deadline: `ways`'. HTTP: `transport`'s. What this process trusts: `trust`. How many at once, and when to stop: the package's. The options a connection is held to: `tls`.

## Offers
- `tlsProcesses` (`size`, the helpers at once): `over(socket, peer)`, the stream of the plaintext, `chain`, what reads the peer's chain, and `ended`, its helper's end seen, or none, the socket destroyed, where no place is free or it is stopped; `starts`, whether a helper starts, told by starting one in the place a connection would take and ending it, once however often asked at a time; `stop`.
- `Peer` (`host`, `servername`, `options` as `tls` gives them, `chain`, whether the peer's chain is wanted). `HelperGone`: the stream's error where no process started or it ended on its own, telling nothing of the peer.

## Invariants
- The helper is `helper.mjs`, started by `process.ts` in the form guard holds it to: this node, a 16 MiB heap, none of the parent's environment but `OPENSSL_CONF`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and `NODE_EXTRA_CA_CERTS`, no standard input or output, and of node's flags `--use-openssl-ca` alone. It imports node's TLS `connect` alone, and ends itself once its parent's channel is gone, a handshake under way worked through first.
- There is no fallback: a connection given here is never made in this process, whatever fails.
- TLS reads the peer's bytes in the helper alone: it is told to open the connection once it says it has the socket and this process's copy is closed; a TLS peer says nothing before. A helper that ends before leaves no connection open.
- The options go as data, the floor's keys among them. The authorities are those this process trusts (`trust`), unless the options name them: node's own default or OpenSSL's store as the helper, this same node, trusts by itself, reading the variables at each start; any other set goes as data.
- Destroying the stream kills the helper (`SIGKILL`), whatever it is doing; a connection both sides ended, `destroySoon` and a failure do too. Its place is given back once its end is seen, or no process ever started.
- A failure of the connection is the stream's error, with node's code and message; a connection closed before the peer's end is `ECONNRESET`.
- The stream says `secureConnect` once, as the first handshake ends; a later one is not told.
- Where the chain is wanted, the helper reads it as `peerChainOf` does (a test holds the two alike) and hands it over as DER, 128 KiB at most, all certificates together. One it cannot read, or past that, is not handed over: `chain` throws, and the connection stands. Reading what the certificates say is the caller's.
- A message that is no object, data that is no string, a chain of another shape or past that bound, and the socket taken or the handshake done said twice are a helper broken, `HelperGone`: none throws here. The bound is on what is read from the message, not on the message.
- The peer's plaintext is read only once this side has written, so a peer that speaks first waits in TCP, not in this process.
- One chunk at a time is on its way, 64 KiB at most to the helper, so its heap never fills with a body or an answer. No credential reaches it but in the request's own bytes.
- `stop` kills every helper, waits until each is seen to end, and none is started after.
- Provisional: it goes once node bounds what a TLS handshake may cost.

## Depends on
- `tls` (the options' type, the chain), `trust`; node's `child_process` (`fork` alone, in `process.ts`), `tls` (`connect` alone, in the helper), `net` (the socket's type), `stream` and `path`
