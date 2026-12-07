<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Plans and work references

Choose work from [Forward plan](FORWARD_PLAN.md#now), within the authority in
[AGENTS.md](../../AGENTS.md). The [fleet scorecard](FLEET_SCORECARD.md) and
[MVP contract](../quality/MVP.md) define acceptance; plans do not prove completion.
For the one working loop, use [The Z23 way](../THE_Z23_WAY.md);
[Developing](../dev/DEVELOPING.md) gives procedure and the
[worker protocol](../agent/agent-protocol.md) covers parallel work. [Handoff](../agent/HANDOFF.md)
explains how to verify host status; current observations belong in task evidence.
Check your working directory with `pwd`. List checkouts with `git worktree list --porcelain`.
Assign different files to each worker. Report the full commit hash.
See the [Commons framework](../commons/FRAMEWORK.md) for the architecture.

## References

PLAN and DESIGN describe scope or intent; TARGET defines acceptance; LIVE
describes a mechanism; CONTRACT defines an interface; RETAINED preserves cited
rationale. Verify implementation and receipts before relying on any record.

| File | Role | Purpose |
|---|---|---|
| [`FORWARD_PLAN.md`](./FORWARD_PLAN.md) | PLAN | scoped acceptance and implementation context under AGENTS.md and the fleet A+ scorecard |
| [`FLEET_SCORECARD.md`](./FLEET_SCORECARD.md) | TARGET | thirteen owner-adopted A+ bars; work order is the Now list in `FORWARD_PLAN.md` |
| [`CERTIFIED_DEVELOPMENT_PLAN.md`](./CERTIFIED_DEVELOPMENT_PLAN.md) | DESIGN | owner direction of 2026-12-01: development as certified transitions (trust by signature, content-addressed proofs, signed receipts, async agents, evidence-derived lessons, hermetic gates); seven slices in dependency order |
| [`INSTANT_UX_AND_INFO_PHYSICS.md`](./INSTANT_UX_AND_INFO_PHYSICS.md) | DESIGN | owner direction of 2026-12-06: information-physics laws for instant `<16 ms` wallet UX (Frame-1 cache, push deltas, one-icon node+wallet, compact bootstrap) and instant builds/lands (per-TU object reuse, disjoint-cone parallel proof, 2s cross-target pre-flight) |
| [`self-verified-tip-plan.md`](./self-verified-tip-plan.md) | DESIGN | the `G-SOV` sovereignty-gate design + open hardening items; `G-SOV` is the active gate in `sovereignty_controller.c` |
| [`SOVEREIGN_MACHINE_MESH_PLAN.md`](./SOVEREIGN_MACHINE_MESH_PLAN.md) | DESIGN | owner-paired Linux/macOS/Windows machine discovery, private transfer, typed control, secure remote-service tunnels, and hot-swap acceptance |
| [`ZCODE_DEVELOPMENT_NETWORK.md`](./ZCODE_DEVELOPMENT_NETWORK.md) | DESIGN | agentic C23 development-network contract: canonical task/evidence objects, real ZBuild worker, requester-led P2P work, typed create/use/improve, and durability lanes |
| [`ZCODE_DEVELOPMENT_PRODUCT.md`](./ZCODE_DEVELOPMENT_PRODUCT.md) | DESIGN | v0.1 C23 product contract: measured expert-workflow baseline, project/work front door, bounded context/adapters/repair/review, self-hosting benchmark, and fresh-checkout acceptance |
| [`SEMANTIC_MANIFEST.md`](./SEMANTIC_MANIFEST.md) | CONTRACT | per-TU wire format, facts revisions 1–4, optional libclang sensor and advisory planner inputs; conservative fallback and proof limits |
| [`ZCODE_SCIENTIFIC_METAVERSE.md`](./ZCODE_SCIENTIFIC_METAVERSE.md) | DESIGN | owner-directed scientific-object and evidence-network design; includes no-live-funds gates |
| [`ZC23_LIVING_COMMONS.md`](./ZC23_LIVING_COMMONS.md) | DESIGN | people+AI shared-commons design and LC0-LC5 dependency order |
| [`MARKET_ONION_DELIVERY.md`](./MARKET_ONION_DELIVERY.md) | DESIGN | B5 onion-routed chunk delivery: offer v2 endpoint_type=onion wire, `/market/chunk` onion route, session-binding replacement, stub fail-closed policy, and the honest non-goals (timing, gossip metadata) |
| [`fail-safe-architecture.md`](./fail-safe-architecture.md) | DESIGN | the progress law + universal repair ladder; absorbs `sticky-node-plan.md`'s invariants and historical never-stuck rationale |
| [`sticky-node-plan.md`](./sticky-node-plan.md) | DESIGN/RETAINED | the stickiness invariants + gap analysis; §4 (the AAR/MTTUR metric) is cited by `tools/scripts/sticky_matrix.sh`/`sticky_fault_inject.sh` and the Makefile `sticky-matrix`/`sticky-matrix-v1` targets — keep §4 numbered as-is |
| [`reducer-shielded-consensus-plan.md`](./reducer-shielded-consensus-plan.md) | DESIGN | anchor-membership + turnstile enforcement design (not implementation-ready — see its own §8 gaps) |
| [`wt-rom-fetch-engine.md`](./wt-rom-fetch-engine.md) | DESIGN | ROM-bundle fetch engine (client side of ROM delivery): trust model + open items |
| [`os-substrate-plan.md`](./os-substrate-plan.md) | DESIGN | OS-substrate three-rung plan (shell-out removal, `os_proc` shim, sandbox facade) |
| [`os/A1-authority-receipt-idiom.md`](./os/A1-authority-receipt-idiom.md) | DESIGN | the Law-7 privileged-transition authority-receipt idiom, cited by `tools/lint/lintc/gate_build_config.c` |
| [`os/A4-noise-transport-p1.md`](./os/A4-noise-transport-p1.md) | RETAINED | transport interface, parity tests and original Noise proposal |
| [`NAT_AND_ONION_TRANSPORT.md`](./NAT_AND_ONION_TRANSPORT.md) | DESIGN | onion-as-universal-rendezvous / clearnet-as-fast-path transport design notes (NAT traversal, onion hosting, package swarm); P2P-layer policy only, no consensus surface |
| [`DIRECT_TRANSPORT.md`](./DIRECT_TRANSPORT.md) | DESIGN | UDP datagram fast path + PEX-lite clearnet discovery + disclosure posture (`onion`\|`clearnet`\|`none`) + `zses:v1` session invites; application plane only, no consensus surface; complements NAT_AND_ONION_TRANSPORT |
| [`REMOTE_COMMAND_CHANNEL.md`](./REMOTE_COMMAND_CHANNEL.md) | DESIGN | `z23 remote <node> <leaf>`: carrying the typed command registry over the mesh instead of a shell — wire shape reusing the file-service session, owner-minted capability naming the leaves it grants, three typed refusals. Classification + gate have landed (`engine/composition/remote_command_classes.def`, `tools/lint/lintc/gate_remote_command_classes.c`); no transport, no dispatcher, no remote execution |
| [`service-result-convergence.md`](./service-result-convergence.md) | LIVE | `struct zcl_result` convergence ratchet inventory + lane plan for `engine/services/`; gate is live, this is the shrinking-floor inventory |
| [`PQ_HYBRID_RELEASE_SIGNATURE.md`](./PQ_HYBRID_RELEASE_SIGNATURE.md) | DESIGN | ZRS1 hybrid release signature: Ed25519 AND SLH-DSA-SHAKE-128s over the same zid prefix, v2 doc trailer layout, domain separation, resolved decisions, pair pins, k-of-n and migration plan; pair-pin and threshold gates are implemented in `tools/command/release_pin.c`; deployment policy remains separate |
| [`secure-transport-design.md`](./secure-transport-design.md) | DESIGN | Noise_XX transport protocol contract (implemented, default off) |
| [`separate-verifier.md`](./separate-verifier.md) | DESIGN | separate-account proof verifier: threat model, root setup and teardown, and slices; slice 1a (signed record, root-pinned key, admission) is `tools/dev/verify_attest.{h,c}` |
| [`verifier-contract-v2.md`](./verifier-contract-v2.md) | DESIGN | `z23verify.fixed_result.v2`: byte encoding of pins, launch request, result packet, launch receipt, signed record v2, store key and layout; retired v1 artifacts and refusal tokens |
| [`verifier-install-packet.md`](./verifier-install-packet.md) | DESIGN | root install and qualification packet for the fixed-result launcher, worker, signer and publisher: build hashes, accounts, trust files, key, units, qualification, RED fixtures, teardown |
| [`verifier-images.md`](./verifier-images.md) | DESIGN | fixed-result verifier images and seccomp filter: image format, discovered GCC 14 closure, pin values, no-root completeness proof, root install commands |
| [`wire-next-wave-specs.md`](./wire-next-wave-specs.md) | DESIGN | next-wave `simnet_wire` lane specs (eclipse/partition, bandwidth/reorder, app-layer flows) |
| [`session-substrate-probes.md`](./session-substrate-probes.md) | RETAINED | Linux session isolation guidance and historical probe results |
| [`agent-spend-policy-design.md`](./agent-spend-policy-design.md) | LIVE/RETAINED | scoped asset authority; preserve the cited "Minting + presentation" and "Enforcement" headings |
| [Round-2 parity audit](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/work/parity-audit-round2-findings.md) | HISTORICAL | Findings that motivated the consensus lock-in tests; use current doctrine and source for present behavior |
| [`ZC23_FAMILY_COMMONS.md`](./ZC23_FAMILY_COMMONS.md) | DESIGN | additive pre-genesis protocol foundation: family commons + evidence economics objects and commands |
| [`SHOP_COMMAND.md`](./SHOP_COMMAND.md) | DESIGN | owner-approved `app shop` one-command sovereign storefront specification; not an execution queue |
| [`ZC23_DISTRIBUTION_RULES.md`](./ZC23_DISTRIBUTION_RULES.md) | RETAINED | owner-decided phase-C2 policy record; simulation-only and not an execution queue |
| [`WIRE_COMPILE_CACHE.md`](./WIRE_COMPILE_CACHE.md) | DESIGN | Commons WIRE lane working note: transfer framing, POINTER/PROVIDER discovery records, and the cross-node compile cache; subordinate to `../spec/c23-package-format.md`, which wins on any disagreement |
| [Retrieval receipt: six-task cohort](./retrieval-gold-evidence/retrieval-gold-benchmark-b663f019ed20d6ece26aa94b5dfe92f41bd4c0be.jsonl) | EVIDENCE | evaluator replay and metric ceilings |
| [Retrieval receipt: v2 cohort](./retrieval-gold-evidence/retrieval-gold-benchmark-476e66661523.jsonl) | EVIDENCE | evaluator and per-task ranking replay |
| [Retrieval receipt: scope proxy](./retrieval-gold-evidence/retrieval-gold-benchmark-705d16ccab6b.jsonl) | EVIDENCE | directory-taxonomy proxy, not semantic scope or reuse success |
| [Retrieval receipt: identifier/reference permutation](./retrieval-gold-evidence/retrieval-gold-benchmark-25fe3e353288.jsonl) | EVIDENCE | sealed retrieval metrics; scanner completeness and reuse success unobserved |

## Other records

- [Former task proposals](https://github.com/z23c/z23/blob/fe3c97920409d8fc93a7996c390e2b2af2d64450/docs/work/NEXT_TASKS.md) are archived in Git.

- [Agent fleet](AGENT_FLEET.md): fleet operation and measurement.
- [Bootstrap plan](BOOTSTRAP_PLAN.md): proposed bootstrap, not a public installer.
- [Retrieval corpus](RETRIEVAL_GOLD_CORPUS.jsonl): historical benchmark tasks.
- [Seed work cards](cards.jsonl): inputs to native work selection.

## Maintaining this index

Keep current records linked here. Before retiring a file, search all tracked
callers, including C, headers, tests, command tables, impact rules and lint
baselines. Preserve required on-disk contracts and unique evidence; repair live
citations and navigation in the same change. Historical references should name
an exact Git revision. Recover earlier text with
`git log --follow -- docs/work/<name>.md`.

Other topics: [development](../dev/README.md), [agents](../agent/README.md),
[node](../node/README.md), [Commons](../commons/README.md),
[quality](../quality/README.md).
