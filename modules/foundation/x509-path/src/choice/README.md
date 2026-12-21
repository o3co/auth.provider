# choice

Internal module of `x509-path`: choosing the one chain a path is validated along, within bounds, from what a peer sent and what the caller trusts.

## Responsibilities
- Reads the caller's trust once, indexed, and chooses the shallowest chain from a leaf to an anchor, every edge checked, its work bounded whatever a peer sends.

## Not here
- Validating the chain chosen, its dates and the rules: `x509-path`'s `pathOf`, through the engine and its rules.

## Offers
- `trustOf` (anchors, intermediates, whether anchors must be self-signed) → `Trust`; a certificate that is not one, or, asked so, an anchor not self-signed, is a TypeError.
- `chosen` (a leaf, what the peer sent, the trust, the most intermediates) → the chain (leaf, intermediates, one anchor), or `malformed`, `path`, or `too many intermediates` where that alone left an issuer out. The most intermediates is 0 to 14; any other is a TypeError.

## Invariants
- An issuer is a certificate node reads as the certificate's issuer (`checkIssued`: names as OpenSSL compares them, key identifiers too) whose key verifies its signature; nothing else is an edge, a self-issued certificate included.
- A certificate the peer sent is an issuer only where the trust holds it or its key is RSA or RSA-PSS with a public exponent of 64 bits at most, or EC on P-256, P-384 or P-521; any other, and a key node cannot read, is no issuer, and no signature is checked under it. Fixed, as bounds on work with no case for changing them: 64 bits is what OpenSSL already holds RSA keys over 3072 bits to, and the curves are the engine's.
- What the trust holds is the caller's, held to no shape, and so is a copy of it the peer sent. A trusted key node cannot read is no issuer and refuses no trust, but an anchor over one is not shown self-signed: a TypeError where self-signed anchors are asked. A peer can still have a signature checked under a trusted key once for each certificate entered: that cost is the caller's.
- Each certificate's public key is read once: the trust's when it is read, a sent one once a choice. A copy sent or held again is the same certificate, its public key not read again, whether node could read it or not.
- A path through a sent key out of shape is never chosen: where one was the shallowest, a deeper path through others may be, which `pathOf` then holds to every rule of the caller's.
- Breadth first from the leaf; a certificate (by DER) is entered once, so a cycle ends.
- Bounds, the same for every caller but by its `maxIntermediates`, as each hands it a chain an outside party chose: at most 10 certificates sent, or `maxIntermediates` and one more where that is more (every intermediate a caller allows can be sent), 4 issuers to a certificate and 32 certificates entered, and `maxIntermediates` deep; past any, no chain (`path`). So a choice checks a bounded number of signatures, each under a key of bounded shape or one the caller trusts.
- Issuers come from what was sent, all of it, and from the trust, found by the certificate's authority key identifier and by its issuer name's DER as written. Where those find no issuer in the trust, every trusted certificate is asked, in DER order, so one whose name is written in another string type is found as node compares names: at most the trust's size in `checkIssued` for each certificate entered.
- Among the shallowest chains: those sent first, in the order sent, then the trust's, in DER order.
- Cost: each certificate entered, 32 at most, checks each sent once and asks the trust as above: at most 32 × sent signatures under sent keys, 320 at 10 sent and 480 at 15, reached where the trust holds intermediates its own signatures lead through. Entering the leaf and what was sent alone, a choice checks (sent + 1) × sent: 110 and 240.
- No modulus is capped: the costliest sent key is RSA of 16384 bits, OpenSSL's largest, with a 64-bit exponent. The cost test measures the most checks under such keys, through intermediates the trust holds and through what was sent alone, under P-521 through what was sent alone, and such keys beside small PSS-signed certificates, and logs each.
- Measured on an Apple M5 Pro (Node 26.15.1, OpenSSL 4.1.1), the most of a few runs, against the platform's store of 118 roots and one more: 480 checks under 16384-bit keys 1.1 s, the worst, and 320 of them 0.73 s; through what was sent alone, 240 of them 0.52 s and 110 0.24 s; under P-521 0.06 s and 0.03 s; 16384-bit keys beside small PSS-signed certificates at most 0.14 s; an ordinary chain of two intermediates under 1 ms.

## Depends on
- node's `X509Certificate`; `pkijs`, `asn1js`; `x509-path`'s reading of DER
