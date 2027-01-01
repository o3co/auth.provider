# conformance

## Responsibilities
- Owns the conformance test base: the area contract, scene composition, the driver contract and selection, assembly of the new system, the pattern mode (every scene on one pattern's app), shared tools.
- Its internal modules for running a target: `drivers` runs the new system, on a scene's parts or a pattern's app; `audit` keeps the events a target sends; `patterns` runs every pattern's areas.
- Its internal modules for fault scenes: `relay` causes a fault between an app and Redis at a known point and shows it happened; `store-wire` reads the Redis adapter's wire for it; `faults` runs a Redis topology and its nodes' faults; `promotion` promotes a replica without losing what the primary took; `ask` sends a node commands; `clock` moves a process's clock; `deployment` runs a scene's app as instances on a topology; `fault-scene` is what a scene does with that deployment beside its faults.

## Not here
- Scenes and scene vocabulary, and the set-ups for legacy and new (each area's conformance module). Starting the legacy system (`conformance-legacy`). The internals of the system under test.

## Offers
- Area (`area`: name and shape of its parts), scene composition (`sceneOf`), registration of set-ups for the new system (modules and sections, store kind; a set-up is told the modules composed, and the sections are those it gives knowing them)
- Driver contract: start with a scene, and on the new system the PEM files its process trusts besides the system's (`trustedCertificates`, for a party it reaches over https under a certificate of its own) → root URL or boot refusal, stop, storage failure (only when the scene asks for it), the mail sent where the driver runs a relay, `can` (the needs the target cannot provide) and `differs` (among the differences the owner decided, those the target answers differently).
  - A target's stop sends SIGTERM, then SIGKILL past its grace (40 seconds, beyond the kernel's stop deadline, unless the launch gives one), and fails where the target is still there after it.
- Driver registration (`registerDriver`) and selection by `CONFORMANCE_TARGET` (`areaTarget`; the default is the new system)
- Pattern mode, with `CONFORMANCE_PATTERN` naming a pattern on the new system: `full` is the full template, `full+opt-ins` adds every feature that opts in
  - An area may adapt its part to the app's modules (`onNew`'s third argument): a set-up with a party the app reaches at loopback, started before it and stopped after it, or a reason to leave the scene out because the app chose an alternative, which even `full+opt-ins` leaves out; with `full+opt-ins`, a scene whose modules the app lacks fails
- The pattern runs (the script `patterns`, internal module `patterns`), and their list as the runs `spec-checklist` reads (the script `evidence-runs`)
- Audit events (`auditEvents`, internal module `audit`): the need a scene states to read them, and a running target's trail
- Starting a process and waiting for it to respond (`launch`), in a process group of its own where asked (then killed with what it started, and a stop, a kill, a refusal or a timeout answered only once the whole group has ended, zombies left alone; a group is never signalled once its id may be another's); a refusal tells all the target wrote, read 2 seconds at most while its output is held open; a free port (`freePort`); the environment a process starts from, only `PATH` and `HOME` (`baseEnv`).
- Shared tools: a throwaway Redis (`startRedis`, on the settings its caller gives, as `drivers` does; paused as a hung store is and, resumed, back once it answers again, within ten seconds), a second start that can cause a storage failure (`faultyTarget`), a fake HTTP server (`fakeHttp`) for a scene's outside parties (keeps every request, its body as text and as bytes, and answers as the area's script says, in JSON, text or bytes; plain http at loopback)
  - A fake's script that fails fails the scene when the fake stops
- Test tools (`./testing`): `fakeSmtp`, a fake SMTP relay for a scene's mail (plain SMTP at loopback, on a free port each run; keeps every message, decoded, and finds the latest to an address); a fault run (`CONFORMANCE_FAULTS=1`): `faultRun` tells a scene it is in one, and `faultRunReporter` fails the run where a fault scene (`*.faults.case.ts`) did not run
- Fault tools (`./testing`), as their modules' cards say: `startDeployment` and its instances, their output among what they tell (`deployment`), `startTopology` and its nodes (`faults`), the relay's match, command, answer and records, with `Dropped` and `Role` (`relay`), and whether this host can move an instance's clock (`hostLibfaketime`).
  - The store's writes, reads, roles and refusals as it matches them (`store-wire`): `storeWrite`, `storeRead`, `keysOf`, `writtenValues`, `runIdOf`, `sameMark`, `confirmation`, `isNoReplicas`, `isOutOfMemory`.
  - A scene's own deployment with the waits and repointing around a fault (`fault-scene`): `on`, `instanceOf`, `successes`, `ready`, `reconnected`, `recovered`, `replicasOnline`, `repointed`, `failover`.

## Invariants
- Holds neither feature vocabulary nor legacy-system names.
- Does not read scene parts; knows only area names.
- The scene-side store marks say only whether a failure can be caused and whether a store that can lose data is accepted.
- Does not depend on the contracts of the modules under test.
- Touches only the HTTP interface and boot refusals.
- A scene that contains a part of an area with no set-up fails before start.
- So does a scene about the absence of a module another one needs, on the new system.

## Depends on
- `create-app` (generates the new system's target), `trial` (the local layer it boots on), `combinations` (what modules need to run, the features that opt in), `docker-client` (every docker call, within its time). The system under test is touched only over HTTP

## Vocabulary
- Scene: a neutral description of the target's features and configuration that a test requires. A collection of named area parts.
- Area: the unit that owns scene vocabulary and set-ups. The base knows only its name.
- driver: an implementation that takes a scene and runs the target.
- not-in-pattern: a scene left out because the pattern's app lacks a module it asks for, composes one it is about the absence of, or chose an alternative, its Store among them; neither `cannot` nor `differs`.
