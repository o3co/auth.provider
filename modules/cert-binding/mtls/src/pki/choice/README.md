# choice

## Responsibilities
- Chooses the shallowest chain from a leaf to an anchor, every edge checked, its work bounded whatever a client sends.

## Not here
- Validating the chain chosen, its dates and the policy: `pki`'s path, through the engine and its rules.

## Offers
- `chosen` (a leaf, what the client sent, the anchors, the most intermediates) → the chain (leaf, intermediates, one anchor), or `malformed` (what pkijs, or node where it reads, does not read as a certificate; or a leaf node does not read), `path`, or `too many intermediates` where that alone left an issuer out.

## Invariants
- An issuer is a certificate node takes as the certificate's issuer (`checkIssued`: names as OpenSSL compares them, key identifiers too) whose key verifies its signature; nothing else is an edge, a self-issued certificate included.
- What node reads: pkijs reads a certificate's key first. Node reads the leaf only where its key is RSA, RSA-PSS, EC on a named curve, Ed25519, Ed448, ML-DSA or SLH-DSA, and else the leaf is `malformed`; a sent certificate only where its key is RSA, RSA-PSS, or EC on P-256, P-384 or P-521, and else it is no issuer. A curve is named, not written out (RFC 5480).
- The lists are fixed, with no setting. The leaf's holds the kinds a client signs a TLS 1.3 handshake with that node on the image a generated app builds on reads, an EC key naming its curve (RFC 5480); so not DSA, which TLS 1.3 signs no handshake with (RFC 8446 §4.2.3). The sent's holds the kinds the engine verifies.
- A sent certificate's key is in shape where node reads the certificate and, for RSA, its public exponent is 64 bits at most. A sent certificate is an issuer only where its key is in shape; any other, and a key node cannot read, is no issuer, and no signature is checked under it. Fixed, as a bound on work with no case for changing it: 64 bits is what OpenSSL already holds RSA keys over 3072 bits to.
- An anchor, or a sent copy of it byte for byte, is the operator's and held to neither list nor shape. A certificate, by DER, is one candidate a choice.
- A signature is checked under an RSA or RSA-PSS key only where it has as many octets as the modulus (RFC 8017 §8.1.2, §8.2.2); one of another length is no edge and takes none of the checks. An anchor's key too.
- A path through a key out of shape is never chosen: where one was the shallowest, a deeper path through others may be, and `pki`'s path still judges the path chosen by its every rule.
- Breadth first from the leaf; a certificate (by DER) is entered once, so a cycle ends.
- Bounds: at most 10 certificates sent, or `maxIntermediates` and one more where that is more, and 4 issuers to a certificate; past either, no chain (`path`). No choice looks past `maxIntermediates` deep: where that alone left an issuer out, `too many intermediates`.
- Signatures: at most 4 checked for each certificate a path may hold short of its anchor, the leaf and `maxIntermediates`: 20 at the default 4, 60 at the most, 14. Where a choice would check one more, no chain (`path`), though the next were the anchor's; a chain as deep as allowed needs one a certificate. Fixed, as a bound on work: it follows `maxIntermediates`, and 4 is the issuers one certificate may have.
- No modulus is capped: a large key makes a large certificate, and each certificate it signs carries a signature as long as its modulus; the leaf and the chain sent are each at most 16,384 characters (`client-certificate`'s bound on a header), and together at most Node's bound on a request's headers, 16 KiB by default, so few large ones fit.
- Cost, measured on the image a generated app builds on (`node:24.24-alpine`, OpenSSL 3.5.10) at Node's default bound on headers: P-521 certificates named alike, each a candidate issuer of every other, spend the checks in about 19 ms at the defaults (10 sent) and 45 ms with 14 intermediates allowed (15 sent); with the rest of the 16 KiB filled with certificates as costly to read as any, up to about 35 and 60 ms.
- RSA keys of 8192 and 16384 bits with 64-bit exponents, as many as fit, take about 12 and 14 ms on the same image. The cost test runs each of these and logs it.
- Among the shallowest chains: those sent first, in the order sent, then the anchors, in DER order.

## Depends on
- node's `X509Certificate`; `pkijs`; `asn1js`; `pki`'s reading of DER
