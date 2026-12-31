# mfa-entry

## Responsibilities
- Judges a session against second factors: the entry requirement `mfa` sets for using a session and for changing credentials, and whether a session proved a second factor recently.

## Not here
- The subject's factors, and whether one counts or the witness agrees: `mfa`, asked through `mfa-reading`'s `factorReading`.
- Proving a factor, raising a session or stepping up: `mfa-flows`. Sessions and their recent window: `session`.

## Offers
- `secondFactors.provenRecently(context)`: whether the session proved a second factor within `session`'s recent window; a recent sign-in never stands for one.
- `secondFactors.mayBind(context)`: whether a session may bind its subject a factor, for its own enrolment, which asks the binding proof itself: the rule `credentials` judges by, short of the first-binding gates' part; the answer passes on unread.
- Contribution to `session-requirements`' entry requirements, named `mfa` as answers and records outside name it, judging `use` and `credentials`. Contribution to `mfa`'s `enforcers`, without which `mfa` refuses to boot.

## Invariants
- Under `mfa.mode = required`, using a session needs `mfa` among its amr, else `mfa_required`; boot is refused unless a composed kind both counts and adds `mfa`, since no session could then be used.
- A second factor was proven at the session's last raise that added `mfa` (its raise time), else at a login whose amr holds `mfa` (its authentication time); a raise adding anything else says nothing of one.
- Changing credentials needs `mfa` added recently (as `session`'s `recent` tells), or a recent login while no counting factor is held; else `step_up_required`. A login at a time the upstream did not give is never recent, nor is the `mfa` it says it proved.
- A recent login alone, with no counting factor held, falls short with `mfa_enrollment_required` where a first-binding gate may ask a proof (its `mayAsk` answering anything but `false`): a first counting factor, passkey or IdP link then stands behind it, the factor bound through the session's own enrolment (`mayBind`), whose binding asks the proof.
- So a session whose subject holds no counting factor registers, lists, renames or removes passkeys, or links an IdP, only while it carries `mfa` recently, or once it binds one that adds `mfa`. It is said of sessions alone: a request made with no session is for the module that takes it to judge.
- Under `mfa.mode = optional`, where a gate may ask and no composed kind both counts and adds `mfa`, nothing lifts that until a proof given in the session admits `credentials`, and every start warns `mfa-entry.no_first_binding`; boot goes on, as refusing would push deployments to ask no proof. Under `required`, that composition is refused at boot first.
- Every credentials entry first asks `mfa` whether a counting factor is held: a factor store that cannot answer makes the entry unavailable, however recent its second factor. The witness is asked only where no counting factor is held, and there one that cannot answer, or that marks the subject, makes it unavailable too.
- Comes once `mfa` and `session` are both composed, through `combinations`; an app composed by hand must compose it, or sessions are not held to second factors at all.

## Depends on
- `kernel`, `session`, `session-requirements` (the entry requirements), `mfa` (composed with it, and its `enforcers`), `mfa-reading` (the reading of the factors), `mfa-extensions` (the kinds, the `mfa` amr, and the first-binding gates)
