<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Upgrade the Ironwood testnet

Use **Ironwood testnet** as the network name across software upgrades. Identify each rule change by its migration ID and revision. A node release can carry several reviewed migrations. The pinned ballot catalog sets their activation terms. Installing a binary alone does not activate them.

Select the trial with `-testnet-profile=ironwood-testnet`. Older builds use `-testnet-profile=ironwood-release2`. Both spellings select the same profile in builds that support the new name. Keep the existing data directory and check RPC chain `ironwood-rel2`. The selector `ironwood` belongs to a separate rehearsal with its own history. See the [Ironwood testnet guide](IRONWOOD_TESTNET.md) for trial qualification.

On a running test node, use `z23 core chain ballot` to read the pinned catalog, each proposal revision, its vote count and its activation height. Compare the parent hashes of two peers at the same height.

<!-- claim: symbol-present core.chain.ballot engine/composition/commands/core.def # read the pinned ballot -->

The following design describes the migration lifecycle. The native resolver checks prerequisites, conflicts and consent. Public activation also requires branch-specific validation, undo and restart qualification.

<!-- claim: symbol-present migration_activation_resolve engine/services/src/migration_activation.c # rule selection -->

## Isolate the network first

A configurable profile identifies its genesis and initial consensus manifest. Independent profiles can exercise different rule combinations and activation heights in separate node processes and stores.

A genesis profile fixes reproducible genesis bytes and hash, initial active migration IDs, protocol version, network and address domain parameters, replay protection, and a commitment to the genesis-independent initial deployment manifest. Separate profiles with incompatible genesis rules need distinct chain identities, peer discovery, datadirs, wallets and address domains. Agree on collision-checked network magic and transaction branch IDs before launch. Port numbers are configurable and do not establish chain identity. Never import spendable production state or keys. Record genesis reconstruction vectors and require a handshake mismatch test even if two profiles share a display name. Local rehearsal uses explicit peers, disposable keys and test-only funding.

Build the initial commitments in a reproducible order. First encode the baseline consensus identity, initial active revisions and ordered round parameters, including each genesis-independent proposal revision and height. Commit the profile digest in the genesis coinbase, mine genesis, then derive the network-bound ballot catalog from that digest and the resulting genesis hash. A deployment signature may now bind both. Putting the final ballot digest into the initial manifest would introduce a hash cycle. A fixture with one proposal, three proposals and a change to one of their heights produced three distinct genesis hashes. Native header admission accepted all three matching children and refused all six cross-profile children with valid proof of work. A production profile must also bind its wallet and transaction replay domains.

Keep network selection, consent to follow a proposed fork, and miner signalling separate. The first chooses genesis and storage. The second authorizes a known transition on the node. The third expresses miner readiness. Nodes following the same profile and ancestry must derive the same rules. A node missing or declining a locked-in change stops at H−1 with a diagnostic. An operator who wishes to keep mining legacy rules selects an explicitly separate fork continuation with independent chainstate and peer routing. Old software may follow a legacy branch without understanding a proposal. Upgrading a binary does not itself schedule a deployment.

## Migration registry and deployment proposals

A migration is a versioned, reviewed C23 implementation. Give it a stable ID bound to its semantics and canonical conformance vectors; attest source/build identities separately. Declare prerequisites, incompatible migrations, affected validation and state domains, transaction format or signature-domain changes, and any forward/reverse state transformation. Register handlers explicitly in the binary. The profile selects compiled handlers by ID; mined bytes never supply executable code.

Compose independent checks as the conjunction of their predicates. If two migrations write the same consensus field, require an explicit ordering dependency with tested joint semantics or mark them incompatible. Sort the dependency graph topologically with stable ID tie-breaking. Reject cycles, duplicate IDs and unknown required dependencies before a node participates. Block H uses one atomic transition from a parent active set to a successor active set. Journal state edits and the active-set identity in the same block-connect transaction; disconnect restores the parent in reverse order. An interrupted transition must leave the old or new state complete. A data-format migration that cannot be undone needs a branch-scoped new store or a tested replay-from-checkpoint path before admission.

A proposal is deployment data. Its revision identifies the predecessor ruleset or eligibility conditions, requested migration IDs and bundle semantics. The deployment catalog binds that revision to the selected genesis, voting round, threshold and activation height. Authenticate announcements through the existing signed release channel. Review and pin a round catalog before S. It maps compact vote slots to proposal IDs in canonical order. A profile can select a fixed-height activation for deterministic private testing or select miner-signalled activation. Both use the same resolver and ruleset registry. For later rounds, include catalog updates in an already agreed deployment or an explicitly accepted fork profile; a late announcement never changes a running window.

For an ordinary independent migration, use one proposal. For an inseparable combination, use one atomic proposal containing several migrations. At a given H, independently qualified proposals form a candidate set. A conflicting newcomer loses to a rule already active. In the remaining candidate set, mark both endpoints of every conflict simultaneously. Defer all marked proposals before pruning unsatisfied dependencies. Repeatedly remove proposals whose prerequisites are neither active nor surviving. Never add a removed proposal back during this round. Apply complete atomic bundles only. Normalize overlapping requests for an identical migration so it runs once. Specify resolution at proposal granularity for overlapping multi-migration bundles, with golden vectors, before enabling that feature. Record deferred reasons. Multiple compatible proposals crossing threshold together activate together regardless of miner ballot ordering.

Publish the new ruleset fingerprint computed from the genesis domain and the canonical active migration IDs and versions. Map each supported transaction-signing epoch on the profile to an unambiguous replay domain. Check the 32-bit wire branch IDs against other supported epochs and profiles; never assume truncating a ruleset hash makes a unique branch ID. Prepare interoperability and collision tests for every supported signing combination. Reject unsupported combinations explicitly. Broad combinations require a stable handler interface and dependency rules, not a separate named network implementation per combination.

## Miner signalling infrastructure

The R2 signalling candidate at Git commit `949bc2e77b9ca4369c52722ea7be514a310f2649` supplies the shared C23 ballot encoder used by the mining RPC and tally service. Use the final zero-value coinbase output. Its 71 script bytes begin with `6a455a32335601` (OP_RETURN, a direct push of 69 bytes, ASCII Z23V, version 1), followed by a 32-byte catalog digest in supplied byte order and a 32-byte bitmap. Slot zero is the low bit of byte zero. Assign every slot from zero through the catalog size minus one. The evaluator accepts 1–256 slots. If any higher bit is set, the whole ballot contributes zero votes. The same applies to an incorrect prefix, digest or output value. A coinbase without a marker counts in the denominator. The caller supplies validated blocks. Missing coinbase data within the window prevents a tally.

For the 95% signalling mode, require at least the ceiling of 95W/100 accepted blocks on the candidate branch. Every proposal in that mode uses this rule for its own window. Validate it when loading the profile and pin it in the catalog commitment. Additional threshold policies require a separately identified deployment mode. A vote slot names a proposal, which can request an atomic set of migrations. Select the next ruleset from the parent's qualified proposals and check local consent before validating block H. A node missing consent stops with its last valid tip and reports the required proposal and catalog.

Template generation inserts the selected ballot before computing the Merkle root and preserves subsidy, fees, height and extra nonce. Expose round digest, per-proposal slots, readiness state, and exact coinbase output in the template RPC. Pool software may preserve, replace or omit it, then recompute the Merkle root and mine that block. Full nodes count only accepted blocks on the candidate branch. Header-only observation requires the coinbase and a verified Merkle path. A miner preference or an unverified pitch never installs a rule or counts as a block.

## Deterministic switch at height H

For each round use one fixed window of W blocks from S through E inclusive, where E = S + W − 1. The manifest specifies S, W, integer threshold K, minimum lead time G and activation height H. Validate W > 0, 1 ≤ K ≤ W, G ≥ 1, and H ≥ E + 1 + G with checked height arithmetic. Count at most one vote per proposal per valid block on the candidate branch in the window. This measures blocks produced and is only an estimate of miner readiness. Ignore signals before S or after E. Keep protocol validity and voting separate.

| Height being validated | Rules and status determined from its parent |
|---|---|
| Below S | Parent rules, scheduled |
| S through E | Parent rules, signalling. Record this block's vote after validating it |
| E + 1 through H − 1 | Parent rules. Each proposal meeting its K through E is threshold-qualified on this branch; publish the deterministic resolution, conflicts and missing dependencies |
| H and later | At H apply the resolved compatible set atomically. If it is empty, retain the parent set. Expired and deferred proposals need an explicitly scheduled new round |

In R2's two-peer rehearsal, S=1, W=20, E=20 and H=23. Both peers agreed on all 20 block hashes. Nineteen signalling coinbases met the threshold, with blocks 21 and 22 reserved for the old rules. By the evaluator's threshold rule, eighteen signals in a twenty-block window expire. Replaying the observed coinbases produced an active evaluator result for height 23. Qualification still requires two nodes enforcing the transition, testing both branches and restarting from persisted state.

Derive the next-block rules from the **candidate's parent branch**, including during IBD. Cache the accepted block's tally and deployment state by block hash through the reducer and undo lifecycle. Fork choice compares accumulated work among branches valid for the selected ruleset. A reorg crossing E can remove lock-in; a reorg crossing H can reverse activation. Invalidate templates, mempool eligibility, note witnesses and wallet confirmations against the new parent. Restart, reindex, pruning and snapshot restore must reconstruct or authenticate equivalent state. A snapshot alone cannot establish missing signal history without a defined trust policy. Do not infer zero votes from a missing body or globally rewrite a height table while comparing competing branches.

### Reducer integration and recovery

At contextual validation, identify the candidate's actual parent by hash and require the authenticated deployment snapshot for that parent and pinned catalog. Resolve the rules for H before checking transactions. A missing snapshot, unknown qualified revision or declined local consent holds processing with the last verified parent and a diagnostic. Keep that local outcome out of the invalid-block index. The script validator can run ahead of the UTXO writer; waiting for a parent snapshot must leave the writer free to finish the parent. Count the candidate's ballot only after its required validation succeeds.

Commit the child hash, parent hash, catalog identity, active ruleset identity and per-slot counts in the kernel transaction that advances the UTXO frontier. The reorg unwind must restore the snapshot pointer and the UTXO cursor in the same transaction. Require durable state for the exact hash before publishing the new tip. On restart cross-check both identities. Where pruning or snapshot bootstrap removed voting-window bodies, replay authenticated history or hold at the last verified parent. Route alternate block-connect and bootstrap entry points through the same profile rules before enabling them.

Exercise a branch with 19 signals and a branch with 18 over the same 20 heights. Switch the selected parent across the end of voting and across H. Compare the active set, accepted transactions, next template and wallet eligibility on each branch. Interrupt the process on both sides of its durable commit, reopen the stores, and demand the same results as replay from genesis.

## Pool policy at activation

A profile that activates the Sapling net-deposit freeze needs an available exit path for existing holders. Require the Ironwood verifier before activating a mixed-pool migration. Pre-fund test notes before the switch. The per-transaction balance rule, change handling and protected miner rewards are specified in the [Sapling deposit proposal](#proposed-sapling-deposit-freeze).

## Qualifying the block header for public v6 mining

Once Sapling is active, ZClassic beta15 verifies that the header's final Sapling root matches the cumulative Sapling tree after applying the block. Zcash ZIP 244 commits to a light-client history root and a transaction authorizing-data root in its header. ZIP 229 carries v6 authorizing data, including the applicable shielded anchors, into that commitment. The txid Merkle root alone cannot distinguish every change to those bytes. [Beta15 block validation](https://github.com/ZClassicCommunity/zclassic/blob/c003d1a77c0b42294e817dc436813f5880a190a4/src/main.cpp#L2861) · [ZIP 244 block header changes](https://zips.z.cash/zip-0244#block-header-changes) · [ZIP 229 block commitments](https://zips.z.cash/zip-0229#blockcommitments)

Before enabling public v6 mining, pin how the trial commits to authorizing data and preserves Sapling frontier verification. Specify the header field or commitment location, encoding, activation boundary and treatment of legacy transactions in mixed blocks. A private fixture or a root returned by RPC establishes no public activation rule. The native authorizing-data root routine can supply the digest for comparison.

<!-- claim: symbol-present ironwood_auth_data_root engine/services/include/services/ironwood_auth_data_root.h # native root for the qualification vector -->

Publish a mixed v4/v6 block and its independently computed Sapling root, txid Merkle root, authorizing-data root and serialized header. Include a second fully authorized transaction encoding with the same txid and different authorizing data if the chosen profile permits one. With the original header retained, both reference clients must reject the mismatched commitment even when transaction proofs and signatures verify. Exercise template production, block admission, replay and a reorganization across activation. Historical blocks from Sapling activation onward must continue to satisfy the beta15 Sapling check.

## C23 implementation and verification sequence

- **Dedicated network profile.** Extend network selection, bootstrap, storage isolation and node status. Land the profile with readiness gating until it can actually validate Ironwood. Run existing mainnet, testnet and regtest goldens and explicit cross-network refusal tests.
- **Transaction and proof pipeline.** Implement strict v6 serialization and ZIP 229 digests using the existing C23 hash primitives. Pin the Z23 policy for pre-existing v4 transactions, v5 support and whether the distinct legacy Orchard pool is enabled. ZIP 229 presupposes v5 and Orchard on Zcash; neither is established on Z23. Cover mixed-version block authorizing-data commitments, the v6 anchor moves from effecting to authorizing data, and the correct per-pool txid/auth/sighash domains. Qualify the Orchard-protocol curve arithmetic, note encryption, key derivation, corrected Ironwood circuit, Halo2 verification and proving, spend authorization and binding signatures against pinned independent vectors. Implement separate Ironwood tree, anchors, nullifiers, pool balance and undo. Bind signatures to the designated testnet branch and reject invalid proofs before admitting effects. Keep cross-address and recovery rules aligned with the pinned specification. Parser-only fixtures cannot qualify a payment.
- **Activation and proposal infrastructure.** Add a pure C23 parent-state transition and signal codec with a test oracle. Integrate template production, externally supplied coinbase, block validation, reducer, chain index and replay. Existing height-only upgrade helpers need a parent-context route for conditional deployments. Cover all validation paths including fast sync and side chains. Add proposal/status RPCs exposing tip hash, votes counted, K/W, lock-in block, H, active ruleset, local opt-in and miner signal preference. Emit observable transitions only after the corresponding chain update commits.
- **Wallet and miner interfaces.** Wire construction, proving, fee estimation, address selection, shielding, deshielding, migration, trial decryption and balance display into normal commands. Test the transaction built by one process against a separate validating node and wallet; include fee, change, confirmations, restart and spend-back.
- **Qualification and optimization.** Exercise all eight subsets of three independent migrations, same-height dependencies, conflicting and overlapping proposals, atomic bundle rollback, staggered activation and unknown rules. Exercise K−1/K/K+1, marker absence and wrong IDs, both window boundaries, H−1/H/H+1, both opt-in settings, signal-free miners, competing branches with different lock-ins and reorgs across both boundaries. Compare restart, reindex and snapshot outcomes to a full replay. Verify pre-H Sapling deposits, post-H deposit rejection across block and mempool, post-H withdrawals, same-block deposit/withdrawal pairs, and rollback of both pools. Benchmark proving time, verification throughput, block-connect overhead, memory and wallet scan rate on identified hosts with identical workloads. Measure baseline and optimized C23 builds and retain independent cross-checks for every optimized path.
- **Delivery.** Use native claims, review and required sealed-core unseal/reseal and land gates for actual consensus changes. Publish the opt-in testnet instructions and binary identities after two-node qualification. Pushing reviewed code to main is distinct from activating it on any live chain. A future fork of an existing production chain requires its own network identity or an explicitly coordinated reference-compatible deployment, separate parameter decision, parity review and activation authorization.

Protocol references: [ZIP 229](https://zips.z.cash/zip-0229), [ZIP 258](https://zips.z.cash/zip-0258), [ZIP 244](https://zips.z.cash/zip-0244). Repository seams include `core/chainparams`, `core/consensus/src/upgrades.c`, `core/modules/mining/src/miner.c`, `engine/controllers/src/mining_controller.c`, `core/modules/validation/src/check_block.c`, and the reducer's connect/disconnect and staged reorg paths.

<!-- claim: symbol-present domain_consensus_upgrade_state core/consensus/src/upgrades.c # existing schedule primitive -->
<!-- claim: symbol-present create_new_block_locked core/modules/mining/src/miner.c # template assembly -->
<!-- claim: symbol-present rpc_getblocktemplate engine/controllers/src/mining_controller.c # mining RPC -->
<!-- claim: symbol-present contextual_check_block_impl core/modules/validation/src/check_block.c # parent-context validation -->

## Proposed 200,000-byte block limit

An opt-in network deployment may select this rule independently of proof of work, shielded pool rules and wallet migration. Its only consensus effect is an upper bound on the canonical serialized size of one complete block. The proposed limit is 200,000 bytes inclusive. The validation constants document a historical ceiling of 2,000,000 bytes. The block shape check bounds transaction count. Establish historical serialized-byte enforcement separately by auditing the reference node and every admission path before implementation. The default mining policy already targets 200,000 bytes.

<!-- claim: symbol-present domain_consensus_check_block_size_and_coinbase core/consensus/src/check_block.c # block shape entry point -->
<!-- claim: symbol-present MAX_BLOCK_SIZE core/modules/validation/include/validation/main_constants.h # historical ceiling -->
<!-- claim: symbol-present DEFAULT_BLOCK_MAX_SIZE core/modules/validation/include/validation/main_constants.h # default production policy -->

The [miner signaling guide](MINER_SIGNALING.md) describes the testnet ballot format and how to check lock-in.

### Rule

A deployment must publish its network identity, exact rule revision and activation trigger. For a fixed-height deployment it must specify H. For a signalled deployment it must bind the agreed signal resolver and its parameters. Resolve activation for the candidate block from its parent on the selected network. Starting with the first active block, count the canonical serialized header (including CompactSize solution length and solution), followed by the CompactSize transaction count and all canonical transaction bytes including shielded data. Accept equality. Exclude P2P framing and storage envelopes. Apply the existing historical rules at all earlier heights and on profiles that omit the proposal. Enforcing this restriction alone tightens the set of valid blocks and is a soft fork. A distinct fork network can adopt it as one of its rules.

Use one size predicate for received blocks, submitted blocks, local production and replay. A trusted cached length must refer to the exact validated serialization. Locally assembled blocks require canonical accounting, including CompactSize width changes. Abort locally on inability to compute a length. Keep that error distinct from a deterministically oversized block. Initial sync must enforce the active cap. Reorganizations must select the rules for each candidate parent and refresh next-block templates. Keep historical readers able to decode the original range.

### Observable behavior

For a deployment active from H, the following expectations refer only to the size rule. Each complete acceptance fixture also needs valid transactions, commitments and proof of work.

| Serialized bytes | H−1 | H | H+1 |
| ---: | --- | --- | --- |
| 199,999 | Pass | Pass | Pass |
| 200,000 | Pass | Pass | Pass |
| 200,001 | Pass | Reject | Reject |

Qualify the rule on two isolated peers. Compare canonical serialization with the length used by validation for all three boundaries. Check a block crossing a CompactSize threshold, a block with shielded data, and a block whose transaction bytes alone fit while the full header pushes it over. Run every boundary through peer acceptance and block submission. Compare initial sync, restart and reorg outcomes with full replay. Immediately before activation, the template RPC must report 200,000 for the next block and the miner must fit its generated coinbase and proof in that total. Verify the legacy profile still accepts an otherwise valid 200,001-byte block at the same height.

The cap bounds future block bytes. Estimate actual storage impact using historical block sizes and measure validation cost with identical blocks on the same host. Qualify ordinary Sprout and Sapling withdrawals under the selected cap when composing a migration that preserves shielded exits.

## Proposed Sapling deposit freeze

A migration may adopt this proposal independently of the block-size limit, Ironwood support or a proof-of-work change. Its purpose is to stop new net deposits into Sapling while allowing holders of existing Sprout and Sapling notes to withdraw. Here a deposit means a **net inflow per transaction**. A holder can still pay another Sapling address from existing shielded funds.

### Activation and value flow

Give this rule revision its own slot and activation height H in the [miner signaling catalog](MINER_SIGNALING.md). Once the rule qualifies on the candidate's parent branch, enforce it starting with block H. Preserve historical validation before H and on a deployment that omits the rule. On replay and branch changes, derive the decision from the candidate parent.

For each transaction, use the signed Sapling value balance. A negative balance moves value into Sapling, and a positive balance releases value from it. Require `value_balance >= 0` after ordinary structural decoding and amount checks. Treat a legacy version without Sapling as having zero Sapling balance. It requires no extra proof verification, allocation or database lookup. For any newly supported transaction version, explicitly identify its Sapling balance when qualifying this proposal.

<!-- claim: symbol-present tx_structural_check_value_balance core/consensus/src/tx_structural.c # signed Sapling balance bounds and accounting -->

| Otherwise valid transaction | Result under this rule |
| --- | --- |
| Transparent or Sprout funds produce net Sapling inflow | Reject |
| Net Sapling inflow and a larger withdrawal in a separate transaction in the same block | Reject the block |
| Zero Sapling balance, including an internal transfer | Allow |
| Positive Sapling balance, including a partial withdrawal with Sapling change | Allow |
| Sprout exit to a transparent recipient, with no Sapling bundle | Allow |

Apply the predicate independently to every transaction, including coinbase when its version permits a Sapling bundle. Preserve all existing proof, anchor, nullifier, amount, fee and binding-signature checks. Mining and mempool admission should use the same next-block rule as block validation.

### Spendability of miner rewards

Current ZClassic rules prohibit shielded outputs in the coinbase itself. Mainnet and testnet also require a transaction spending a coinbase output to have no transparent outputs. Ordinary regtest disables the latter check. Freezing new Sapling deposits could therefore strand mature rewards even if existing Sapling notes remain withdrawable. Before scheduling this rule, demonstrate a wallet-supported path from a mature reward to spendable funds under the selected network rules, including fees. Exercise rewards created both before and after H, with coinbase protection enabled. Record each transaction and recipient balance. A deployment without a demonstrated path must defer activation.

<!-- claim: symbol-present tx_structural_check_coinbase_restrictions core/consensus/src/tx_structural.c # coinbase shielded components -->
<!-- claim: symbol-present fCoinbaseMustBeProtected core/chainparams/src/chainparams.c # network-specific coinbase protection -->
<!-- claim: symbol-present utxo_delta_apply_tx_fee engine/jobs/src/utxo_apply_delta.c # spends of coinbase outputs -->

### Exit qualification

Start two isolated peers with spendable pre-activation notes in each pool. Pin the source block hash and independently replay its history. At H−1, H and H+1, exercise full withdrawals less fees, partial withdrawals with change, and signed Sapling balances of −1, 0 and +1 zatoshi. For a Sprout-to-Sapling transaction that the new rule rejects, also demonstrate the holder's Sprout-to-transparent path. Check that wallet restart, rescan and restored spending keys can locate and spend each eligible note. Record recipient balances, fees, inclusion and double-spend rejection. Repeat across a reorganization that crosses the voting window and H.

When composing this rule with the [200,000-byte block limit](#proposed-200000-byte-block-limit), demonstrate spendable exit transactions under the cap on both peers. Include the coinbase, complete header and transaction count when checking block size. Keep the archived verification of an old spend and the construction of a new wallet withdrawal as separate pieces of evidence. A migration is ready for users only after both pools have a working withdrawal path.
