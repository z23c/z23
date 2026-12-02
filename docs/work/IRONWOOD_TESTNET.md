<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Ironwood testnet and wallet qualification

Start here for the proposed public wallet trial and the evidence from its private rehearsals. Beta16 public discovery and a confirmed wallet migration remain open. The standalone test chain starts at genesis with disposable funds.
For the operator workflow and current trial blockers, see the [public trial guide](IRONWOOD_PUBLIC_TRIAL.md).

## Public wallet trial requirements

Beta16 should offer **Ironwood testnet** from the wallet network chooser and an equivalent node startup mode. From a clean installation, a tester should be able to select the network, discover a public peer, sync and see test funds. Show the network name while receiving, reviewing a migration and viewing its confirmation. Switching back should reopen the original wallet and network. Keep peer discovery, network traffic, node data and wallet storage separate for each testnet generation.

The planned public trial carries balances forward from a published mainnet block and provides a faucet. Pin the fork height and hash and verify the inherited state, including Sapling commitments and spent nullifiers. Before enabling sends, demonstrate with disposable keys that a signed post-fork payment is rejected on the other network in both directions. Keep existing mainnet wallets and backups out of the trial. Provide faucet-funded test notes so participation requires no production seed. Publish any replacement network's identity and let testers explicitly select it.

The proposed fork keeps normal ZClassic block timing, caps serialized blocks at **200,000 bytes**, and stops new net Sapling deposits while preserving withdrawals and Sapling change. Qualify the exact size boundary with 200,000-byte and 200,001-byte blocks. For beta17, bind miner support to the exact rules. For beta18, publish the threshold, counting window and activation height before voting, and qualify both the threshold-met and threshold-missed outcomes.

The wallet's **Migrate Sapling to Ironwood** action should accept a chosen amount or the full spendable Sapling balance. Before ordinary wallet authorization, show the network, amount leaving Sapling, the node's relay floor (100 zatoshis), the amount arriving in the user's Ironwood wallet after the fee, and remaining Sapling balance. No migration is fee-free: a migration that cannot pay the relay floor is refused at relay (2026-12-01). Track pending and verified status separately. Verify the recipient can recognize the note after reopening the wallet and a second synced node independently confirms its transaction. Exercise one zatoshi, a partial balance with change, and a full balance spanning multiple notes. Five test ZCL is the demonstration amount.

## Historical mainnet state rehearsal on 2026-12-02

These two mainnet observations are reference points for rehearsing inheritance. The public trial still needs a selected fork parent and fresh qualification at that exact hash.

| Mainnet height and block hash | Sapling commitments | Spent Sapling nullifiers | Sapling pool (zatoshis) |
| --- | ---: | ---: | ---: |
| 3,339,599 · `00000b1efeaa1dbf89006c34086eb226da22713abe7ccbc65601a13a4445e75c` | 1,067,213 | 455,976 | 3,294,148,973,449 |
| 3,339,699 · `000003354ac7f18ef45cffc3c273e461fc4d6fc314675cf38d47e77bc27843ec` | 1,067,217 | 455,977 | 3,298,289,568,449 |

The Windows rehearsal matched the serialized Sapling frontiers from a C23 replay to the stored beta15 frontier bytes. It compared every spent nullifier from both block archives against a copy of beta15 chainstate after removing later spends. For a reproducible set digest, sort the 64-character lowercase display hashes lexicographically, append LF after each hash, and SHA-256 the resulting bytes.

| Height | SHA-256 of serialized frontier | SHA-256 of sorted spent nullifiers |
| --- | --- | --- |
| 3,339,599 | `9f4e1dd87bc4dd7dadb7dd95ad344b583a273250c6b7ab4ab276e1d797b40536` | `e85faf9e141b983ada10936e5a5a1485653490d06f3918cc09f1e1dcf2ddcc85` |
| 3,339,699 | `24c1a1027f0889da8fa4330bb02e9df33c051a2ddd9758ad88c5b95450314090` | `29091db3ad10017067349957285369eb318bd039a66eec3fdee241dfabb4eac2` |

Preserve historical Sapling anchors when rehearsing the fork. Between heights 3,339,279 and 3,339,709, C23 verified 13 mainnet transactions containing Sapling spends. Two needed an anchor older than the immediately preceding block's root. A spend at 3,339,709 used the root from 3,339,699. Changing one authorization-signature byte caused that transaction to fail verification. Public testnet qualification still requires signed payments rejected across networks in both directions and confirmation of a fee-paying migration.

The Windows evidence packet has CAS root `9a7393f011457eb4921a517ac97e31f6e9b2a63f5e5621939177b45a6530f058`, file SHA-256 `cc6634e7702e21041dc0d9565903bf3536a872021145e73ec3e24f8fe885ed68`, and size 3,119 bytes. Use the signed offer to identify its provider. [Fleet bundle retrieval](../agent/FLEET_BOARD.md#hand-a-commit-over-onion)

A verifier on a second host reproduced both full nullifier-set digests, commitment counts and serialized frontiers from its mainnet node. Its imported baseline metadata recorded height 3,176,324, while the recorded best block matched height 3,176,325. The comparison used active-chain block hashes to identify both observations. The evidence packet from the second host has CAS root `250015e485732289717f147ea452d1aaf315349ffcca4112ba1a19a1b6ebd21d`, file SHA-256 `920ec3886a81d23069c250e08d02dbab57b7f850372da1589ba39f98978fe34f`, and size 6,597 bytes.

## Private Release2 qualification on 2026-11-29

The public trial is pending. The following observations used disposable wallets and the private Release2 node binary with SHA-256 `952599d3884d925c97ba3d31e6734e60153ced379476f8b4755fe6a4c3e4cab4`, except for the separately qualified size boundary. Heights below belong to individual test histories.

| Check | Observed result |
| --- | --- |
| Serialized size | A private cap-active branch accepted 200,000 bytes and refused 200,001. |
| Holder withdrawal after the vote | With 19 of 20 signals for each slot, a holder withdrew 1 test ZCL from 1.25 at height 145. The ordinary withdrawal paid 100 zatoshis and returned 0.24999900 to Sapling. A second node synced from genesis and found transaction `33ce4a169cbb773c89da61cedaab31439d68745fc48fed962357ddde70930653` in the same block. |
| Freeze at equal parent heights | An inactive branch mined a 0.01 test ZCL deposit at height 146. At height 145 the active branch still held the input and rejected the same signed deposit at relay. It also rejected a solved block carrying the deposit and accepted its empty sibling. |
| Wallet display | The read-only chooser displayed 6.25 test coins in Sapling at height 107, with a separate 5-coin ordinary single-send limit. Switching back to the ordinary profile and reselecting Release2 restored the funded view. |
| Zero-fee migration | A reference signer spent a funded one-zatoshi test note entirely into Ironwood. Native decoding yielded Sapling +1 and Ironwood −1. Relay returned “insufficient fee”. In a mined candidate at height 104, the script and proof stages recorded success. The reducer remained at height 103. Transaction `31f3185c36a079840c295521e7a9fa17c7ef2f90e7692ec225c5ede0df9e18b4` has no confirmed receipt from that run. **2026-12-01:** the zero-fee relay exemption admitted on 2026-11-30 was removed by owner directive (a free relay path is a spam vector); a migration now pays the relay floor. |

On separate Linux hosts, a fresh R6 node connected to R2 through an SSH tunnel with host-key verification. Using an explicit peer, it synchronized from genesis to height 145 in 2.038 seconds and verified the withdrawal in block `05927e723af6691f5199bdc07790e37f59d46184f899924bb8c070f17abe51e4`. Public seed discovery remains unqualified.

For a private Release2 rehearsal, let the node initialize its empty profile directory before staging the [selected ballot manifest](../../tests/fixtures/ironwood/selected-manifest.json). Starting with only a ballots directory already present triggers the profile identity refusal. With the pinned selector and an empty directory, the node writes its identity and reports the missing catalog. Install the exact manifest under `ballots/<catalog-digest>.json` in that profile and restart with the same pin. The public wallet installer still needs to perform and verify this sequence for its own release identity.

On Windows, choose an existing parent folder on a local drive controlled by your account. Follow the [private node startup instructions](IRONWOOD_PUBLIC_TRIAL.md) with that folder as `-datadir`. The node creates and authenticates its `ironwood-release2` child. Keep the parent and its ancestors at their original locations while the node runs. If you supplied a parent explicitly, open the GUI with `z23-wallet --node=ironwood-testnet "--datadir=<parent>\ironwood-release2"`. Verify the Ironwood testnet title and the reported block height. The private trial starts at genesis and requires an explicit peer for a second node.

<!-- claim: symbol-present main_research_bind_storage engine/entry/main_research.c # Windows child stays pinned from selection through startup -->

The native recipient separately recovered exactly one zatoshi and five test ZCL from two funded v6 wires. A changed note commitment failed both checks. Ordinary relay rejected both zero-fee payments. An independent replay identified the height-104 blocker as missing authenticated Ironwood nullifier history. In the five-coin run, the node retained applied height 108 after receiving header 109.

An ordinary withdrawal also survived a rollback test. Disconnecting height 145 returned the withdrawal to the mempool and removed its confirmed payment and change. A wallet restart preserved that pending state at height 144. Reconsidering the block restored the original tip and both confirmed wallet amounts.

Before publishing a joinable beta16 network, qualify fee-paying relay (a migration pays the relay floor; zero-fee relay is refused by design since 2026-12-01), block application, wallet authorization and recipient recovery together. Check the public profile’s 75-second target, discovery and isolation on two clean installations. Private Release2 uses a 150-second target. If a short-lived trial is replaced, publish the replacement generation and its identity, give it a separate wallet and datadir, and have testers select it explicitly.

### Reproducing the checks

From a build-ready checkout, run the registered groups for signal counting, rule selection and shielded authorization. The signed five-coin vector exercises the cryptography independently of live wallet funding. [Five-coin vector](../../tests/fixtures/ironwood/holder-five-output-only.v6)

```sh
make t-fast-exact ONLY=miner_signal_round,miner_signal_catalog,research_rules,research_rules_gate,ironwood_bundle_auth
```

<!-- claim: symbol-present ironwood_bundle_auth tools/dev/test_group_catalog.def # registered mixed-pool authorization check -->
<!-- claim: symbol-present research_rules_gate tools/dev/test_group_catalog.def # registered parent-rule checks -->

For the live trial, fund notes before activation, record their commitments and the proven parent, and compare branches at the same height. Confirm the identical signed deposit still has an unspent input on both. Submit it to the mempool and in a solved block, then submit an empty sibling as a control. For migration, record the native fee, both signed pool balances, the second node’s applied inclusion hash and the amount recognized by the reopened recipient wallet.

## Standalone rehearsal network identity

The sealed research descriptor selects Ironwood by its 276-byte genesis below. Its P2P port is 28033, its RPC port is 28023, and its data directory is named `ironwood-research`. It specifies no discovery seeds. Its inherited Overwinter and Sapling activation heights are both disabled. Testing a Sapling withdrawal on this chain requires an agreed activation schedule and spendable notes before the deposit freeze takes effect. A fresh-chain rehearsal must also allow 100 blocks for coinbase maturity before funding those notes.

<!-- claim: symbol-present CHAIN_RESEARCH_IRONWOOD core/chainparams/include/chain/chainparams.h # explicit research chain identity -->
<!-- claim: symbol-present init_research_params core/chainparams/src/chainparams.c # network parameters and inherited upgrade schedule -->
<!-- claim: symbol-present ResearchBaseParams core/chainparams/src/chainparamsbase.c # RPC port and data directory -->
<!-- claim: symbol-present COINBASE_MATURITY core/params/include/consensus/consensus.h # funding a fresh-chain rehearsal -->

The offline `profile-create` tool builds a different kind of fixture. Its 272-byte genesis commits to a supplied manifest. Use `profile-inspector` with a separately agreed catalog digest to verify that fixture. For the Ironwood ballot example below, use the 276-byte genesis and the catalog digest printed in this guide. Both the network identity and the genesis enter the catalog hash. [Offline build and check recipe](../../tools/dev/profile_inspector.mk).

<!-- claim: symbol-present GENESIS_SIZE tools/dev/profile_inspector/common.h # offline fixture wire size -->
<!-- claim: symbol-present catalog_digest engine/services/src/miner_signal_catalog.c # network-bound catalog identity -->

## Genesis

| Field | Candidate value |
| --- | --- |
| Block hash, display order | `0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7` |
| Coinbase txid and Merkle root, display order | `5b311545eb0a91c0b813e94b62a1cff6b29fee9c948f0dc8bf3fee59747c860d` |
| SHA-256 of the serialized block | `d205e8a42fcad376d3610c2a7203bd94840c21189f6075701953d50b01e7b91c` |
| Header | Version 4, timestamp 1795737600, zero parent and final Sapling root |
| Research mining parameters | Equihash (48,5), compact target `0x200f0f0f`, little-endian nonce 1 |
| Coinbase | Version 1, message `Ironwood research testnet 2026-11-27`, one zero-value OP_RETURN output |

Concatenate and hex-decode the lines below to obtain the 276-byte block. The 177-byte header includes the Equihash solution. The next byte gives the transaction count. Double SHA-256 of the header gives the raw block hash. Reverse the digest for display. Hash the single transaction the same way to reproduce its txid. The header contains the Merkle root in raw digest order.

```text
0400000000000000000000000000000000000000000000000000000000000000
000000000d867c7459ee3fbfc80d8f949cee9fb2f6cfa1624be913b8c0910aeb
4515315b00000000000000000000000000000000000000000000000000000000
0000000000c8086b0f0f0f200100000000000000000000000000000000000000
0000000000000000000000002418165051b5ee3aa3bb33654e2a069bfadba042
a5675987b7634bba54c037fe261cbddfc2010100000001000000000000000000
0000000000000000000000000000000000000000000000ffffffff252449726f
6e776f6f6420726573656172636820746573746e657420323032362d31312d32
37ffffffff010000000000000000016a00000000
```

## Version 6 transaction fixtures

A proposed upstream fixture pins 18 serialized transactions and their expected digests. The file SHA-256 is `b28c107083c3639b8fb6827867e0d08742eecf2c054652cea1d29140cf3e6919`. It uses upstream branch ID `0x37a5165b` and version group ID `0xd884b698`. Use those identifiers when reproducing the upstream results. The November 29 private release selects its own signing domain below. [Pinned transaction vectors](https://github.com/valargroup/zcash-test-vectors/blob/5eb4b7eba44485b18bfffd6bf6928343b485540f/test-vectors/json/ironwood_v6_tx_hash.json) · [Upstream review](https://github.com/zcash/zcash-test-vectors/pull/130)

Acceptance for the C23 transaction codec requires byte-exact decode and reserialization, then agreement on each applicable transaction ID, authorization digest, pool digest and signature hash. The paired Ironwood anchor cases share a transaction ID. The paired nullifier cases have different transaction IDs, as do the paired flag cases. Shielded proof verification, note scanning and spending require separate fixtures.

## Transport and storage

The descriptor uses the message-start bytes `d4 14 83 fa`, in that order. Take the first four raw bytes of SHA3-256 of ASCII `Z23/Ironwood/testnet/transport/v1`, excluding the terminator. An example ping frame is `d41483fa70696e670000000000000000080000002502fa940102030405060708`. Its eight payload bytes have the four-byte double-SHA-256 checksum `2502fa94`.

A node profile needs an explicit startup selector, a separate base datadir and wallet address namespace, and discovery settings for this network. Boot opens wallet and chain stores under the base datadir. The profile must gate each use of compiled mainnet checkpoints and ROM artifacts on positive mainnet identification. Before public use, two fresh full nodes should sync from the candidate genesis, agree on block hashes, survive restart and reject foreign network frames through normal startup.

<!-- claim: symbol-present boot_step_select_chain_and_datadir engine/composition/src/boot.c # compiled startup network selection -->
<!-- claim: symbol-present get_sha3_utxo_checkpoint core/chainparams/src/checkpoints.c # compiled checkpoint provider -->

## First private ballot selection

Private miners signal the block-size cap in slot 0 and the Sapling net-deposit freeze in slot 1 through the coinbase. Qualify competing branches with 19 and 18 votes in opposite slots. [Block-size rule](TESTNET_MIGRATIONS.md#proposed-200000-byte-block-limit) · [Deposit rule](TESTNET_MIGRATIONS.md#proposed-sapling-deposit-freeze) · [Signal encoding](MINER_SIGNALING.md)

The selected release history is a fresh private chain with the fixed genesis above, a separate release identity and data directory. Preserve the existing rehearsal history. The selected schedule activates Overwinter and Sapling at height 0. The sealed rehearsal descriptor retains its historical settings. Start the Ironwood v6 shielded pool at height 1 only after the full verifier is ready. During heights 1–120, mature a protected mining reward, fund Sapling notes, and exercise v6 deposit and spend paths.

The ballot window is inclusive at heights 121–140, with at least 19 of 20 votes required independently for each slot. If slot 0 locks in, its block-size cap activates at height 143. If slot 1 locks in, its Sapling deposit freeze activates at height 144. Equihash (48,5) remains the mining algorithm.


The selected [ballot manifest](../../tests/fixtures/ironwood/selected-manifest.json) is 224 bytes including its final newline. Its fork ID is SHA3-256 of the ASCII string `Z23/Ironwood/private-testnet/2026-11-29/release-1`, without a NUL terminator: `def636460fec42410bf914fcc19541b050787dacd3638d2920ad49d64742ed35`. With the fixed genesis above, the independently expected v1 catalog digest is `bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af`. The manifest file SHA3-256 is `2ab8c84b459c331e946a5848f9a84ed9df5e6c908388d170669c683c47c2b8b5`; it is a file checksum, not the catalog digest.

This manifest describes the two ballot slots and their schedule only. It does not bind the pool verifier, proof of work or peer identity. The selected digest still needs authentication as a release pin and does not establish rule enforcement or startup qualification.

## Signing domain for the November 29 private release

The fresh private release-2 chain uses the v6 signing branch ID `0x3011b17a`. Its little-endian encoding on the wire is `7ab11130`. This selection applies only to the private release. The two independent ballot slots keep the selected catalog described above.

To reproduce the ID, hash the ASCII bytes of `Z23/Ironwood/private-testnet/2026-11-29/release-2` with SHA3-256, omitting the NUL terminator. The result is `cddca51a541c1b371d43649db4048c35601d6b711189dcafac189f5576f14e9c`. Hash the ASCII bytes of `Z23/Ironwood/private-branch/v1` followed immediately by those 32 raw digest bytes. The result is `7ab11130cf08b5e1f323cef90524b2ffd863a68c6def23e28241dc4b440f5508`. Read the first four bytes as a little-endian integer.

The two signed withdrawal fixtures exercise the replay boundary without modifying either transaction. Verify each with its own branch ID, then require rejection with the other ID. The private fixture has SHA-256 `531906ee0328047286fd243b6e832b8af75feba11598cefb12c00c75e30575b1`. The upstream fixture has SHA-256 `4f53da1ce9c4017d34959ae363acb3c4e8fe7c4508d8aa821da71ec8fe2c113e`. [Private withdrawal](../../tests/fixtures/ironwood/private-release-2-withdrawal.v6) · [Upstream withdrawal](../../tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6)

Release-2 transport uses message-start bytes `82 cb 0b 93`, the first four raw bytes of SHA3-256 of ASCII `Z23/Ironwood/private-testnet/2026-11-29/release-2/transport/v1` without a terminator. Its base datadir is `ironwood-release2`. Its P2P and RPC ports are 28133 and 28123, exactly 100 above the corresponding rehearsal ports. These testnet-only choices leave production ZClassic, `testnet3`, `regtest`, and `ironwood-research` unchanged.

<!-- claim: symbol-present researchRelease2Params core/chainparams/src/chainparams.c # deterministic release-2 transport -->
<!-- claim: symbol-present researchRelease2Params core/chainparams/src/chainparamsbase.c # separate release-2 datadir -->

Select it with `-testnet-profile=ironwood-release2` and the selected ballot catalog digest. Startup requires that exact catalog before creating or privatizing the profile directory, and the directory marker distinguishes release-2 from rehearsal.

At height 0 the gate and tip report no v6 signing branch. From height 1 they select `0x3011b17a` through the installed release-2 research binding. The existing rehearsal keeps its independent selection and the upstream `0x37a5165b` fixture domain.

<!-- claim: symbol-present research_rules_gate_branch_id engine/services/src/research_rules_gate.c # binding-selected release-2 signing branch -->
<!-- claim: symbol-present app_testnet_profile_by_name engine/composition/src/boot_node_utilities.c # release-2 startup selector -->
<!-- claim: symbol-present main_research_identity_value engine/entry/main_research.c # profile-specific directory identity -->

Release startup must authenticate the signing domain together with the selected genesis, activation schedule and ballot catalog. Acceptance also requires the private node to enforce the domain at both mempool and block admission, including after restart. The fixture checks cover the transaction authorization component. Integrated release acceptance remains open.

## Example ballot round (not the release schedule)

The [signaling catalog](MINER_SIGNALING.md) uses the raw genesis hash and a separate fork ID. For this example use SHA3-256 of ASCII `Z23/Ironwood/testnet/experimental-round/v1` without a terminator. The fork ID is `0470426015683b2d25ae8014a684975fa4841720b848c22457ee8f510a1ab718`. Hash the exact proposal file bytes at revision `223f48c5fb361f2a0024909fc75cb557bd1c7e37` with SHA3-256 for the two rule revisions below.

| Slot | Proposal | Rule revision | Example activation height |
| --- | --- | --- | ---: |
| 0 | [Block size](https://github.com/z23c/z23/blob/223f48c5fb361f2a0024909fc75cb557bd1c7e37/docs/work/BLOCK_SIZE_UPGRADE.md) | `6768eafc3e43a946ac945bdec839f5cdc751e6be73570b53b6101b65616fa286` | 23 |
| 1 | [Sapling deposits](https://github.com/z23c/z23/blob/223f48c5fb361f2a0024909fc75cb557bd1c7e37/docs/work/SAPLING_DEPOSIT_UPGRADE.md) | `dd9a28179af68e0e8b65831cca98d73c398da03ae66cc0e50f0f810904a664e8` | 24 |

Voting at heights 1 through 20 yields the v1 catalog digest `a2eebcca533c2173cea136af4085fe50d7523b5e0d70b2d895ba0b106f70ff73`. Signal both slots at heights 1–18, only slot 0 at 19, and abstain at 20. On this branch the expected tally is 19 and 18. Slot 0 locks in for blocks 21 and 22 and first reports active for block 23. Slot 1 expires. These heights are test inputs. Selecting any new proof of work requires a separate decision.
