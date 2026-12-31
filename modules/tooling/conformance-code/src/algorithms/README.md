# algorithms

Internal module of `conformance-code`: the scenes of a deployment on its way from one signing algorithm to another.

## Responsibilities
- Checks, with three key rings of which one is chosen for nothing: that the metadata lists the ID token algorithms the operator lists alone, while the key set publishes every ring; that access tokens are signed with the one chosen and taken under it and the one still accepted; that each client's ID tokens and logout tokens are signed with the one it registered; and that a token made with the unchosen ring's own key is neither a live access token nor a hint.

## Not here
- A single instance's rules of the settings, and boot's refusals (`keys`', `tokens`' and `oidc`'s own tests). The legacy build, which signs with one key.

## Depends on
- The package's scene builder and test tools; `conformance` (the target, a back channel's stand-in)
