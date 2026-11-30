# Zcash proving parameters — what your node needs and what it does not

This page explains a change to how the node handles the Zcash zero-knowledge
parameter files: what needs them now, what does not, and how to get them if
you want the part that still does. If you only came here because a mainnet
node parked at boot, read the next two sections and stop.

## What changed and what it means for you

Previously, a mainnet node with no parameter files at `$HOME/.zcash-params`
parked at boot: no P2P listener, no RPC, no peers, held at a named gate
(`crypto_params_missing` in `engine/composition/src/boot.c`). Getting the files was a
precondition for running the software at all.

That gate is gone. A mainnet node with an empty `$HOME` now boots, opens its
listener, syncs headers and blocks, validates every transaction — including
shielded ones — and serves peers normally. The only capability it lacks is
**creating** a new shielded transaction of your own.

## The short version

If you only ever send and receive transparent ZClassic, or you only receive
shielded funds without spending them, you need nothing. Run the node the
normal way; nothing in this page is required reading for that case.

If you want to send a shielded transaction — `z_sendmany` with a shielded
input, or shielding funds into a new shielded output — see
["Installing the proving parameters"](#installing-the-proving-parameters-if-you-want-to-send-shielded)
below.

## Why a validating node needs no parameters

A Zcash parameter file is two things concatenated: a verifying key, followed
by a much larger proving key. Consensus validation — checking a shielded
proof someone else already made — reads only the verifying key. Creating a
new shielded proof needs the proving key as well, and that is the only thing
the proving key is for.

The verifying-key prefix has an exact, fixed size:
`groth16_vk_read_raw()` in `core/modules/sapling/src/bls12_381.c` reads precisely
`868 + ic_len * 96` bytes and stops. Measured against the real files:

| file | verifying-key prefix | ic_len | full file size |
| --- | --- | --- | --- |
| `sapling-spend.params` | 1636 bytes | 8 | 47958396 bytes |
| `sapling-output.params` | 1444 bytes | 6 | 3592860 bytes |
| `sprout-groth16.params` | 1828 bytes | 10 | 725523612 bytes |
| `sprout-verifying.key` | 1449 bytes | (whole file — PHGR13, not Groth16) | 1449 bytes |

Total verifying-key material: 6357 bytes, against roughly 777 MB of
parameter files. `sapling_get_spend_pk()` and `sapling_get_output_pk()` supply
proving-key material for shielded spend and output proof construction. Nothing in block validation, header sync, or peer
serving touches them.

Those 6357 bytes are now compiled directly into the node binary, generated
into `core/modules/sapling/src/params_vk_embedded.c`. Each blob carries its own
pinned SHA-256, checked by `sapling_install_embedded_vks()` before the bytes
are parsed, so a build that patched one of these arrays would fail closed
rather than validate proofs against the wrong key.

The reasoning for compiling them in rather than reading them from a file: a
verifying key that every node must use identically is a consensus constant,
in the same sense the checkpoint table already baked into this repository
is one. Two nodes with different verifying keys are, by definition,
validating different networks. A constant every node must agree on belongs
in the source tree — not in a large file fetched from a host nobody in this
project controls.

## What you lose without the proving parameters

With no proving keys loaded, the native prover reports itself
`NATIVE_PROVER_UNINITIALIZED` and `zclassic_sapling_prover_is_ready()`
returns false. Transparent shielding checks `sapling_proving_available()` before coin selection;
the shielded-spend path checks it after note selection and before witness/proof
construction. If readiness is false, it refuses the send with a named error —
`Shielded proving unavailable (backend=..., status=...)` — instead of ever
attempting to emit an unproven shielded output. There is no path that
produces a broken or unverified shielded transaction; the send simply does
not happen.

The node also names this a standing blocker at boot,
`shielded_spend_unavailable`, under `crypto.params`. That means the
condition is visible in the node's own status reporting from the moment it
starts, not something you only discover the first time you try to send
shielded funds. It is a capability-only blocker: it
stays listed with its remedy, but it does not mark the node unhealthy, stop
public serving, or set `operator_needed`.

Regtest and testnet never enforced the old params gate and still do not;
none of the above is new for those networks. The Sapling pair below is the one
exception to "never enforced": it is used on every network.

## Sending from the Sapling pair alone (phones)

Creating a shielded transaction needs only `sapling-spend.params` and
`sapling-output.params` (about 51 MB). The 725 MB `sprout-groth16.params` and
`sprout-verifying.key` are used for Sprout, and nothing in this tree creates a
Sprout proof. A device that cannot carry the Sprout files can therefore send
shielded funds from the pair.

- **Boot** only records the parameter directory and checks the two files for
  their exact sizes. It reads no byte of them, so a node that never sends holds
  none of the 51 MB and runs no prover self-test.
- **The first proof of a send** checks each file against its pinned SHA-512 and
  checks that each begins with this build's compiled-in verifying key, then
  arms the prover and runs its self-test: a real Spend, Output and binding
  bundle that this node's own consensus verifier must accept.
- **When the send ends** the proving bytes are freed and the prover is disarmed;
  the next send repeats the pin and prefix checks. The self-test runs once per
  proven pair in a process: a later send of the same files (same device,
  inode, size and times) skips it, a replaced or touched file is tested again,
  and a failed self-test is never remembered as a pass. Files copied in or
  replaced after boot are used with no restart.
- **Every network** uses the pair the same way, including regtest and testnet,
  whenever the full four-file set is not complete.
- **A failed check refuses that one send** with a short reason code in the
  error's `status=` field and leaves the node validating on the compiled-in
  keys.

`wallet readiness` reports `sapling.proving_status`: `none`, `pair_present`
(both files present at their sizes, nothing loaded), `pair_armed` (a send is
in progress) or `full_set` (the four-file set is loaded). It carries no path or
key material. A directory with the full set loads exactly as before.

## If the parameter files are present but corrupt

A file that is there but wrong is a different situation from a file that is
absent, and the node reports it as one.

Each of the four files has a pinned SHA-512 checked before any of its bytes
are parsed. If a file fails that check — a truncated or interrupted download,
disk damage, tampering — the node **refuses the whole directory**. No byte of
a file that failed its pin is ever parsed or installed, on any network,
including the one file that had no pin until recently.

Refusing the directory does not stop the node. Verifying keys are compiled
in, so validation runs from those instead and the node syncs, validates and
serves exactly as before. What the corrupt file was carrying that the binary
does not is the proving key, so the node reports the same single capability
blocker a node with no parameter directory reports,
`shielded_spend_unavailable` under `crypto.params` — with a reason that says
the parameters were REFUSED rather than missing, so you know to re-fetch
rather than to install for the first time. Re-run
`tools/scripts/zcash_params.sh verify` to see which file failed.

A corrupt parameter file therefore costs you the ability to *send* shielded
funds until you re-fetch it, and nothing else. It is not a reason for a node
to stop validating the chain.

When the missing-file fallback cannot install the embedded verifying keys,
boot names `params_missing` and parks alive-degraded. If disk parameters are
refused and the embedded-key fallback also fails, the loader names
`params_missing` and leaves its loaded flag false; service startup warns
rather than parking at that check. Mainnet boot also parks if its parameter
loader thread fails to start.

## Installing the proving parameters (if you want to send shielded)

Use `tools/scripts/zcash_params.sh`. It has two subcommands you need:

```bash
tools/scripts/zcash_params.sh verify [dir]
tools/scripts/zcash_params.sh install <src-dir> [dest-dir]
```

`verify` checks the four required files in `dir` (default
`$HOME/.zcash-params`; the node's own `-paramsdir=<dir>` flag points it
elsewhere too) against the pinned sizes and SHA-256 digests below. `install`
copies the same four files from a directory you already have them in,
verifying every file both before and after the copy.

Exactly four files are required. A fifth file some distributions ship,
`sprout-proving.key`, is **not** one of them and is not checked.

| file | bytes | sha256 |
| --- | --- | --- |
| `sapling-spend.params` | 47958396 | `8e48ffd23abb3a5fd9c5589204f32d9c31285a04b78096ba40a79b75677efc13` |
| `sapling-output.params` | 3592860 | `2f0ebbcbb9bb0bcffe95a397e7eba89c29eb4dde6191c339db88570e3f3fb0e4` |
| `sprout-groth16.params` | 725523612 | `b685d700c60328498fbde589c8c7c484c722b788b265b72af448a5bf0ee55b50` |
| `sprout-verifying.key` | 1449 | `4bd498dae0aacfd8e98dc306338d017d9c08dd0918ead18172bd0aec2fc5df82` |

They total roughly 777 MB. They are the public outputs of the Zcash
multi-party parameter ceremonies — the same files any Zcash-family node
uses, not something specific to this project. If this machine already runs
`zcashd` or `zclassicd`, they are likely already at `~/.zcash-params`; check
before fetching anything.

Otherwise, get the four files from wherever you already accept — a copy from
another machine you control, your distribution's package, or any other
source — and run `verify` (or `install`, which verifies for you) before
starting the node with shielded sending in mind. There is deliberately no
flag to override a hash mismatch: these are cryptographic keys, and wrong
bytes are a security failure, not an inconvenience.

### Installing while the node is running

The deferred Sapling pair is checked on each send; the behavior described
above does not require a restart when those files are installed after boot.
Use the reported capability state to distinguish this path from full-set
parameter loading at startup.

Be clear about what this script does and does not do: it moves and checks
bytes you already obtained. It pins no download host, no DNS name, and no
certificate authority, and it does not fetch anything for you. The project
can tell you whether the bytes you found are the right bytes; it does not
hand you a place to find them. That half of the job is still yours.

## Why not fetch these over our own network

This project has its own P2P file delivery for bootstrap artifacts (see
[`docs/ROM_DELIVERY.md`](ROM_DELIVERY.md)), and it can move bytes at the
right scale in principle — 8 MiB chunks, up to 32 GiB per artifact, far more
than the ~777 MB parameter set needs. It does not carry the parameter files
today, for three separate reasons:

- `rom_seed_classify()` in `core/modules/net/src/rom_seed_classify.c`
  recognises consensus-state bundles, the header-chain seed and `.zvsb`
  source bundles; it has no parameter-file kind.
- The ZCODE package store has a 64 MiB per-package cap and serves admitted
  manifests and chunks through the package swarm.
- File-service seeds can also come from connect-only peers and saved peer
  advertisements; omitting `-fileservice` and `-addnode` alone does not establish
  that the seed set is empty.

Fetching the proving parameters over this project's own network remains the
right long-term home for them, and this change makes that a plain
optimisation rather than a prerequisite: a node now reaches the network,
syncs, and validates on its own, with or without that fetch ever landing.

## Maintainer regeneration

`core/modules/sapling/src/params_vk_embedded.c` is generated, not hand-written. To
regenerate it from a verified parameter set:

```bash
tools/scripts/zcash_params.sh vk-extract <params-dir> core/modules/sapling/src/params_vk_embedded.c
```

This is a maintainer-only path: it reads a proving-parameter directory
already on the machine and re-derives the verifying-key prefixes committed
to the repository. It does not download anything and is not part of a
normal node's boot or an operator's day-to-day use. Regenerated output is
expected to be byte-identical for the same input parameter set — a diff in
the committed file should mean the upstream parameters changed, not that the
extraction is nondeterministic.
