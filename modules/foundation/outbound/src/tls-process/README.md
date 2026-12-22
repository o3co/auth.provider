# tls-process

Internal module of `outbound`: a TLS connection made in a helper process of its own, ended with it, so what a peer sends in it is never this process's to work through.

## Responsibilities
- Starts one helper process per connection, hands it the connected socket, and carries the connection's plaintext as a stream.
- Ends the helper with the stream, and holds its place until its confirmed end.

## Not here
- Which connections are made here, connecting, the proxy's tunnel, HTTP and the deadline: `transport`'s. How many at once, and when to stop: the package's. The options a connection is held to: `tls`.

## Offers
- `tlsProcesses` (`size`, the helpers at once): `over(socket, peer)`, the stream of the plaintext and `ended`, its helper's end seen, or none, the socket destroyed, where no place is free or it is stopped; `starts`, whether a helper starts, told by starting one in a place of its own and ending it, once however often asked at a time; `stop`.
- `Peer` (`host`, `servername`, `options` as `tls` gives them). `HelperGone`: the stream's error where no process started or it ended on its own, telling nothing of the peer.

## Invariants
- The helper is `helper.mjs`, started by `process.ts` in the form guard holds it to: this node, a 16 MiB heap, none of the parent's environment but `OPENSSL_CONF`, no standard input or output. It imports node's TLS `connect` alone, and ends itself once its parent's channel is gone, a handshake under way worked through first. Node's own flags are not carried to it, but the one below.
- There is no fallback: a connection given here is never made in this process, whatever fails.
- The peer's bytes are read by the helper alone: it is told to open the connection once it says it has the socket and this process's copy is closed. A helper that ends before leaves no connection open.
- The options go as data, the floor's keys among them; the authorities are those this process trusts (`tls.getCACertificates`, so `NODE_EXTRA_CA_CERTS` too), unless the options name them. Where node trusts OpenSSL's own store, which it does not name, the helper is started to read it too (`--use-openssl-ca`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`).
- Destroying the stream kills the helper (`SIGKILL`), whatever it is doing; a connection both sides ended, `destroySoon` and a failure do too. Its place is given back once its end is seen, or no process ever started.
- A failure of the connection is the stream's error, with node's code and message; a connection closed before the peer's end is `ECONNRESET`.
- One chunk at a time is on its way, 64 KiB at most to the helper, so its heap never fills with a body or an answer. No credential reaches it but in the request's own bytes.
- `stop` kills every helper, waits until each is seen to end, and none is started after.
- Provisional: it goes once node bounds what a TLS handshake may cost.

## Depends on
- `tls` (the options' type); node's `child_process` (`fork` alone, in `process.ts`), `tls` (`connect` alone, in the helper; `getCACertificates`), `net` (the socket's type), `stream` and `path`
