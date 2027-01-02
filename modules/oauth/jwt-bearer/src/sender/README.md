# sender

Internal module of `jwt-bearer`: whether a request bringing an assertion proves a key of the assertion's signer.

## Responsibilities
- Holds an entry that asks for it (`sender-proves-signer-key`) to requests proving a key of their assertion's signer.
- Has an entry that could ask say whether it does, and tells where it does not: at boot, and at each token issued to a request proving no key of the signer.

## Not here
- Which keys are a signer's own (the package's `signers`, with the assertion checked). How a key is proved (`sender-binding` and its kinds). Binding the token to the key proved (`grants`). When it is asked, and the refusal's words (`granting`).

## Offers
- `sendersIn` (the build context, the entries) → `refuses` (an entry, the thumbprints of the signer's own keys, the request's binding) and `unprovedAt` (the same → the entry's place, where it takes any sender and the request proved none of those keys), or the refusals of boot; `sendersWith`, the same from its parts; `sendersTakes`.

## Invariants
- A key passes only where it was answered for this assertion's signer: no other signer's, nor one the issuer signs with for all. It need not be the key that signed, another of the signer's being as much its own; a key source that narrows its answer by `kid` leaves the one that signed alone, so an app proves that one.
- A binding counts only by `sender-binding`'s `provesKey`, in the check and in what is told alike, so one of a kind that proves no key (a certificate's) is proof of none.
- Boot is refused at an entry's `sender-proves-signer-key` where its signers' keys are each their own and it is not written: no default is right for both, as `true` refuses an app that sends no proof and `false` leaves an assertion not yet used to whoever holds it. An ID-JAG's entry, or one whose keys are the issuer's whole, need not write it.
- Boot is refused there too where it is `true` and the signers' keys are not each their own (neither a thumbprint subject nor contributed by a module declaring `perSigner`), and where no binding kind composed proves a key. That a client or a kind takes the signer's key at all is not checked: one that does not (a client's `sender-binding.kinds`, `dpop.algorithms`) is refused each time.
- Every start warns `jwt-bearer.any_sender` of each entry whose signers' keys are their own and which writes `false`, and each token it then issues unproved warns `jwt-bearer.sender_unproved` with its client: by the entry's place, never its issuer, subject or key. An ID-JAG's entry is not warned of, and boot refuses it asking (`issuers`): a confidential client presents its assertions, by its profile's rules.

## Depends on
- `sender-binding` (where an entry's signers may have keys of their own), `grants` (a binding's form), `kernel` (the build context); the package's contract, `signers` and `issuers` (an entry's form)
