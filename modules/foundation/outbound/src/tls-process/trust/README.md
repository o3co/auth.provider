# trust

Internal module of `tls-process`: the authorities this process trusts, as a helper of its own is told of them.

## Responsibilities
- Tells which authorities this process checks a peer's certificate against where it is given none.

## Not here
- Handing them to a helper: `tls-process`. What a revocation check trusts: `revocation`.

## Offers
- `trustedHere` → a `Trust`: `default` (node's own set, as started), `openssl-store` (OpenSSL's store, chosen by its flag), or the authorities listed.

## Invariants
- A helper is this same node, so what node or OpenSSL trusts by itself is named, not listed; any other set (`--use-system-ca`, `tls.setDefaultCACertificates`) is listed as it is, never widened to a store.
- Read at each call, so a set the app changes counts from the next connection on.
- Beside `--use-openssl-ca`, a set of none, or of the extra authorities alone, that the app gave `tls.setDefaultCACertificates` cannot be told from the store, which is then named.

## Depends on
- node's `tls` (`getCACertificates`) and `process`
