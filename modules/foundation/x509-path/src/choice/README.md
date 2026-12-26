# choice

Internal module of `x509-path`: choosing the one chain a path is validated along, within bounds, from what a peer sent and what the caller trusts.

## Responsibilities
- Reads the caller's trust once, indexed, and chooses the shallowest chain from a leaf to an anchor, every edge checked, its work bounded whatever a peer sends.

## Not here
- Validating the chain chosen, its dates and the rules: `x509-path`'s `pathOf`, through the engine and its rules.

## Offers
- `trustOf` (anchors, intermediates, whether anchors must be self-signed) → `Trust`; a certificate that is not one, or, asked so, an anchor not self-signed, is a TypeError.
- `chosen` (a leaf, what the peer sent, the trust, the most intermediates) → the chain (leaf, intermediates, one anchor), or `malformed` (what pkijs, or node where it reads, does not read as a certificate; or a leaf node does not read), `path`, or `too many intermediates` where that alone left an issuer out. The most intermediates is 0 to 14; any other is a TypeError.

## Invariants
- An issuer is a certificate node reads as the certificate's issuer (`checkIssued`: names as OpenSSL compares them, key identifiers too) whose key verifies its signature; nothing else is an edge, a self-issued certificate included.
- What node reads: pkijs reads a certificate's key first. Node reads the leaf only where its key is RSA, RSA-PSS, EC on a named curve, Ed25519, Ed448, ML-DSA or SLH-DSA, and else the leaf is `malformed`; a sent certificate only where its key is RSA, RSA-PSS, or EC on P-256, P-384 or P-521, and else it is no issuer. A curve is named, not written out (RFC 5480).
- The lists are fixed, with no setting. The leaf's holds the kinds a peer signs a TLS 1.3 handshake with that node on the image a generated app builds on reads; so not DSA, which TLS 1.3 signs no handshake with (RFC 8446 §4.2.3). The sent's holds the kinds the engine verifies.
- A sent certificate's key is in shape where node reads the certificate and, for RSA, its public exponent is 64 bits at most. A sent certificate is an issuer only where its key is in shape or the trust holds it; any other, and a key node cannot read, is no issuer, and no signature is checked under it. Fixed, as a bound on work with no case for changing it: 64 bits is what OpenSSL already holds RSA keys over 3072 bits to.
- What the trust holds is the caller's, held to neither list nor shape, and so is a copy of it the peer sent, byte for byte. A trusted key node cannot read is no issuer and refuses no trust, but an anchor over one is not shown self-signed: a TypeError where self-signed anchors are asked.
- Each certificate's public key is read once: the trust's when it is read, a sent one once a choice. A copy sent or held again is the same certificate, its public key not read again, whether node could read it or not.
- A signature is checked under an RSA or RSA-PSS key only where it has as many octets as the modulus (RFC 8017 §8.1.2, §8.2.2); one of another length is no edge and takes none of the checks. A trusted key too.
- A path through a sent key out of shape is never chosen: where one was the shallowest, a deeper path through others may be, which `pathOf` then holds to every rule of the caller's.
- Breadth first from the leaf; a certificate (by DER) is entered once, so a cycle ends.
- Bounds, the same for every caller but by its `maxIntermediates`, as each hands it a chain an outside party chose: at most 10 certificates sent, or `maxIntermediates` and one more where that is more (every intermediate a caller allows can be sent), 4 issuers to a certificate and 32 certificates entered; past any, no chain (`path`). No choice looks past `maxIntermediates` deep.
- Signatures: at most 4 checked for each certificate a path may hold short of its anchor, the leaf and `maxIntermediates`, under sent and trusted keys alike: 20 at 4 intermediates, 28 at 6, 60 at the most, 14. Where a choice would check one more, no chain (`path`), though the next were the anchor's; a chain as deep as allowed needs one a certificate. Fixed, as a bound on work: it follows `maxIntermediates`, and 4 is the issuers one certificate may have.
- Issuers come from what was sent, all of it, and from the trust, found by the certificate's issuer name's DER as written. Where those find no issuer in the trust, every trusted certificate is asked, in DER order, so one whose name is written in another string type is found as node compares names: at most the trust's size in `checkIssued` for each certificate entered.
- To find an issuer, pkijs reads no extension's value. Where the name as written finds one in the trust, one whose name is in another string type is not looked for; where it finds none, each of that name is checked as any issuer, within the signatures allowed.
- Among the shallowest chains: those sent first, in the order sent, then the trust's, in DER order.
- No modulus is capped: the costliest sent key is RSA of 16384 bits, OpenSSL's largest, with a 64-bit exponent.
- Cost, against the platform's store and one root more, on the image a generated app builds on (`node:24.24-alpine`, OpenSSL 3.5.10), arm64, the most of 30 runs: every check allowed under 16384-bit keys 54 ms at 4 intermediates, 68 ms at 6 and 143 ms at 14; under P-521 21, 30 and 50 ms; an ordinary chain of two intermediates under 2 ms. With OpenSSL 4.1.1 (Node 26.15.1) on the same machine, 49, 68 and 139 ms, and 8, 10 and 17 ms. The cost test runs each and logs it.
- That cost is of the checks: reading what was sent comes on top, by its bytes, which the caller, or the TLS that took them, bounds.

## Depends on
- node's `X509Certificate`; `pkijs`, `asn1js`; `x509-path`'s reading of DER
