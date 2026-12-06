# Wallet persistence recovery

## 60-Second Everyday Safety Checklist

Read this before any repair. The sections under it are the full procedure.

**Your coins are the keys in `node.db`.** They live inside the node data
directory. There is no separate wallet file to copy by itself. A new empty
data directory is a new empty wallet. It does not hold the old coins.

**Backups are a second copy, outside that directory.** While the node is
running it writes backup files of its own and checks each copy before it
treats the backup as good. Set `WALLET_BACKUP_PASSWORD` when you want those
files encrypted. With no password, the backup is still written, and the keys
are still in it. Section 4, Rotated wallet backups, is the full account.
<!-- claim: symbol-present wallet_backup_encrypt_file contexts/wallet/services/src/wallet_backup_crypto.c # a password wraps the backup file -->

**Check wallet backup status without opening the file.** This asks the
running node. It does not print the backup path, the recovery words, or a
key. The path in the example is a fixture, so this page never aims the
command at a live wallet. Replace `/tmp/z23-wallet-fixture` with the data
directory of the node you mean to check, and keep `--datadir` on the command.

```sh
z23 core wallet backup status --datadir=/tmp/z23-wallet-fixture
```

A calm result has `healthy` true, `backup_available` true, and
`total_failures` at zero. `encrypted_backup_available` true means a
password-wrapped backup is on record. If that is false, follow `next_action`
before you treat the backup as enough. If the node is not running, this
command cannot answer. Copy the data directory first (section 1) and use
section 4. Do not boot a damaged copy just to see a status line.
<!-- claim: symbol-present core.wallet.backup.status engine/composition/commands/core.def # wallet backup status leaf -->
<!-- claim: symbol-present wallet_backup_status_to_json contexts/wallet/controllers/src/wallet_diagnostic_backup.c # status JSON omits backup paths and key material -->

**Never share these.** The recovery words. The wallet passphrase.
`WALLET_BACKUP_PASSWORD`. A backup file. `node.db`. A photo or paste of any
of those. Anyone who has the words, the passphrase, or an unencrypted backup
can spend the coins. The status reply above is safe to read. The files are
not.

**If a disk fails, stop.** Do not delete `node.db` to start clean. Do not
make a fresh data directory and call it recovered.

1. If the disk still mounts, copy the whole data directory to another disk
   before any repair. Section 1 is that copy.
2. Backup files kept outside the data directory (section 4) are the copy
   that survives when the original disk does not.
3. Restore only after the node is stopped, and only by section 4a. A
   restore asks you to confirm. This checklist has no restore command.

What the software is built to protect is summarized in
[Security and integrity](./SECURITY_AND_INTEGRITY.md). Then use the
boot-refusal table below. Those refusals are the node protecting the keys
that are already on disk.

The node refused to boot because it found wallet keys on disk that it could
not safely load. It stopped instead of generating a fresh keypool over them.
That refusal is the protection: an earlier version of this code took the
silent path and made spendable funds unspendable.

Nothing has been rewritten. Every key row is still where it was.

This page covers the three boot refusals that name it:

| code | what the node observed |
| --- | --- |
| `BOOT_WALLET_PERSISTENCE_OPEN_FAILED` | `wallet_keys` has rows, but the wallet persistence layer would not open. |
| `BOOT_WALLET_CANARY_FAILED` | The wallet opened, but its write-then-read self-test failed. |
| `BOOT_WALLET_KEYSTORE_COUNT_MISMATCH` | Fewer keys loaded into memory than there are rows on disk. |

## 1. Copy the data directory first

Before anything else:

```sh
cp -a ~/.zclassic-c23 ~/.zclassic-c23.rescue-copy
```

Work on the copy. The original is your evidence and your key material.

## 2. Where the keys actually live

Wallet key material is stored inside `<datadir>/node.db` (SQLite), in the
`wallet_keys`, `wallet_sapling_keys`, and `wallet_seed` tables. There is no
separate `wallet.dat` file to move.

`<datadir>/wallet_projection.db` is a derived read model, not the key store.
Copying or repairing it recovers nothing.

`z23 core storage query` and `core storage query offline` deliberately
**refuse** any statement that names those tables — they answer
`QUERY_REJECTED: query references secret wallet key material and is denied`.
Do not plan a recovery around reading them through that command; it will not
work by design.

## 3. Read the evidence line

Each of the three refusals prints an `evidence:` line with the measurements
that decided it — the SQLite error code and the `file:line` that produced it,
the canary's own error text, or the two counts that disagreed. That line names
the failing layer. Start there rather than guessing.

Common, checkable causes:

```sh
ls -l ~/.zclassic-c23/node.db ~/.zclassic-c23/node.db-wal ~/.zclassic-c23/node.db-shm
df -h  ~/.zclassic-c23
```

An open failure is usually ownership, mode, or a truncated file. A canary
failure is usually a full or read-only filesystem — the canary writes a probe
row and reads it back through the wallet's own handle, so it fails whenever
the wallet could not durably write.

`BOOT_WALLET_KEYSTORE_COUNT_MISMATCH` is different: it means the loader
dropped rows it could see. That is a z23 defect, not an environment
problem. Keep the rescue copy — it is the only reproduction.

## 4. Rotated wallet backups

The node writes periodic verified wallet backups outside the datadir, so a
damaged `node.db` is not the only copy:

```sh
ls -lt ~/wallet_backups/wallet_backup_*.sqlite | head
```

Each file is a standalone SQLite database holding the eight wallet tables as of
that run, plus a `wallet_backup_manifest` table recording, per wallet table,
whether the source had it and how many rows were written. The service verifies
every one of the eight against the source before calling a backup good; a run
that dropped `wallet_sapling_keys` fails loudly instead of reporting success.
The set includes `wallet_key_encryption`: without its passphrase-wrapped DEK,
restored WKD1 transparent keys would be authenticated ciphertext with no
recovery key.
Check what the last run saw:

```sh
z23 ops state --subsystem=wallet_backup
# last_tables_verified / wallet_table_count / last_missing_tables
```

When `WALLET_BACKUP_PASSWORD` was set, backups are encrypted (`*.sqlite.enc`).
`core wallet restore` decrypts them in place, so a separate decrypt step is only
needed when you want a readable copy:

```sh
z23 core wallet backup decrypt \
  --input='{"from":"<src.enc>","to":"<dst.sqlite>","confirm":true}'
```

(The legacy argv form `z23 --decrypt-wallet-backup <src.enc> <dst.sqlite>`
still works and reads the same environment variable.)

## 4a. Restoring one

`core wallet restore` merges a backup file's wallet tables into
`<datadir>/node.db`. **Stop the node first** — `<datadir>/zclassic23.pid` is the
single-writer lock and the command refuses with `DATADIR_LOCKED` while it is
held. An explicit `datadir` of 1024 bytes or more is refused with
`DATADIR_TOO_LONG` before restore begins, rather than shortened to fit the
1024-byte path buffer.

```sh
systemctl --user stop z23-node

# Rehearsal: runs the real merge in a transaction, rolls it back, and reports
# per table what a commit would do. Name the stopped node's own datadir.
z23 core wallet restore --input='{"datadir":"'"$HOME"'/.zclassic-c23","from":"'"$HOME"'/wallet_backups/wallet_backup_<ts>.sqlite"}'

# Commit (use the plan's commit_input, or add "confirm":true).
z23 core wallet restore --input='{"from":"...","datadir":"...","confirm":true}'

systemctl --user start z23-node
z23 core wallet rescan             # transparent history
z23 core wallet rescan-witnesses   # REQUIRED before spending a shielded note
```

What the report means:

| field | meaning |
|---|---|
| `collision_policy` | always `keep-existing` — a row whose primary key is already in the target is never overwritten |
| `rows_inserted` | rows that landed |
| `rows_collided` | rows the target already had (its row wins) |
| `rows_rejected` | rows the target's schema refused — a real integrity signal, not noise |
| `manifest_mismatches` | the file holds fewer rows than the backup run recorded writing: it was truncated or damaged afterwards |

The restore merges into the schema-correct tables on purpose. Do **not** copy a
backup file into place as `node.db`: the backup's tables are built with
`CREATE TABLE t AS SELECT * FROM src.t`, which copies values but drops primary
keys, CHECK constraints and indexes, and installing that makes the damage
permanent.

Restoring rows does not rebuild derived state. In particular, a restored
Sapling note has no Merkle witness and **cannot be spent** until
`core wallet rescan-witnesses` has run and verified its final tree root against
the block header.

If `core wallet rescan` reports `complete: false`, this node has no block body
for some heights in the range (the usual cause is a snapshot bootstrap, which
clears `BLOCK_HAVE_DATA`). A zero result there says nothing about the wallet —
sync full history first, then rescan again.

## 4b. Beta15 recovery phrase RPCs

`z_getphraseinfo` reports whether the active 32-byte seed can be exported
and lists spendable addresses whose keys the node cannot verify against
that seed. `z_getrecoveryphrase` exports the seed as 24 BIP39 English words
from an unlocked wallet. For a wallet initialized with Z23's twelve-word
phrase, the 24 words encode the seed that the twelve words derived.

`z_restorefromphrase` accepts those 24 words and an optional starting
block height, which defaults to zero. It retains the existing keys,
installs the seed, and rescans with the first 20 external and 20 change
keys and the first five Sapling accounts. The address lists report that
initial derivation range. An offline restore records the height for a
later rescan.

Standard first-run creation installs a 32-byte seed before minting wallet
keys. The first-run backup-waiver path, including unattended development
wallet creation, can create a legacy wallet with random transparent keys
and no Sapling seed. Such a wallet reports phrase availability as false
until a seed is installed. Its legacy keys remain uncovered by the phrase.

## 5. What not to do

- Do not delete `node.db` to "start clean". That is the key store.
- Do not delete `<datadir>/zclassic23.pid` while a node is running; it is the
  single-writer lock, and two nodes on one datadir corrupt both stores.
- Do not re-run the node against the original datadir until the cause named in
  the `evidence:` line is fixed. Every refused boot is harmless; the harmful
  step is the one that writes.

## Related

- `docs/BOOT_INVARIANTS.md` — what each boot stage guarantees, including the
  `wallet_loaded` boundary these refusals sit on.
- `engine/composition/include/config/boot_error.h` — the contract these messages are
  rendered in (`code` / `phase` / `message` / `evidence` / `next[]`).
