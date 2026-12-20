# choice

## Responsibilities
- Chooses the shallowest chain from a leaf to an anchor, every edge checked, its work bounded whatever a client sends.

## Not here
- Validating the chain chosen, its dates and the policy: `pki`'s path, through the engine and its rules.

## Offers
- `chosen` (a leaf, what the client sent, the anchors, the most intermediates) → the chain (leaf, intermediates, one anchor), or `malformed`, `path`, or `too many intermediates` where that alone left an issuer out.

## Invariants
- An issuer is a certificate node reads as the certificate's issuer (`checkIssued`: names as OpenSSL compares them, key identifiers too) whose key verifies its signature; nothing else is an edge, a self-issued certificate included.
- A sent certificate is an issuer only where its key is RSA or RSA-PSS with a public exponent of 64 bits at most, or EC on P-256, P-384 or P-521; any other, and a key node cannot read, is no issuer, and no signature is checked under it. Fixed, as bounds on work with no case for changing them: 64 bits is what OpenSSL already holds RSA keys over 3072 bits to, and the curves are the engine's. An anchor is the operator's and held to no shape. Each key is read once a choice.
- A path through a key out of shape is never chosen: where one was the shallowest, a deeper path through others may be, and the path chosen meets every rule of `pki`'s.
- Breadth first from the leaf; a certificate (by DER) is entered once, so a cycle ends.
- Bounds: at most 10 certificates sent, or `maxIntermediates` and one more where that is more, 4 issuers to a certificate, and `maxIntermediates` deep; past any, no chain (`path`). So a choice checks a bounded number of signatures, each under a key of bounded shape.
- No modulus is capped: a large key makes a large certificate, and the chain sent is at most 16 KiB (`client-certificate`'s bound on a header), so few large ones fit. The costliest is the most certificates a request may send under P-521, each checked against each: at the defaults 10 sent, 110 checks; with 14 intermediates allowed, 15 and 240. The cost test measures those and the largest RSA keys, and logs each.
- Among the shallowest chains: those sent first, in the order sent, then the anchors, in DER order.

## Depends on
- node's `X509Certificate`; `pkijs`; `pki`'s reading of DER
