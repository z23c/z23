<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Separate wallet.db from node.db

Use this page to move an existing node onto an opt-in standalone
`wallet.db`. The default boot is unchanged: with no `-walletdb` flag,
wallet tables stay inside `node.db`. A first node is
[Getting started](GETTING_STARTED.md). Shared-file backup and recovery
stay in [Wallet persistence recovery](WALLET_PERSISTENCE_RECOVERY.md).
Service stop and start are in [Node service setup](NODE_SERVICE.md).

## Why a separate file

Shared mode stores wallet tables in `node.db`. Separate mode stores
them in `wallet.db`: every wallet table, plus the wallet-scoped
`node_state` keys (`wallet_%`). Chain, block, and UTXO rows stay in
`node.db`.
<!-- claim: symbol-present WALLET_DB_MODE_SHARED contexts/wallet/modules/wallet/include/wallet/wallet_sqlite_verify.h # absent -walletdb stays shared -->
<!-- claim: symbol-present wallet_db_sqlite_tables contexts/wallet/modules/wallet/include/wallet/wallet_sqlite_db.h # standalone catalog is wallet tables only -->

Extract copies. It does not delete the wallet rows already in
`node.db`, and it never writes that file. After you boot with
`-walletdb=separate`, live wallet statements use the bound `wallet.db`
connection. Replacing or deleting `node.db` does not delete
`wallet.db`, so the live keys survive a chain rebuild of `node.db`.
The older copy inside `node.db` is the extract-time snapshot, not the
later wallet.
<!-- claim: symbol-present wallet_db_extract_from_node_db contexts/wallet/modules/wallet/include/wallet/wallet_sqlite_extract.h # read-only copy, destination must be absent -->
<!-- claim: symbol-present node_db_wallet_sqlite engine/models/include/models/database.h # bound wallet.db else node.db -->

Wallet begin, commit, and exec follow that same binding, so a wallet
write does not take the `node.db` writer. Back up `wallet.db` (and any
`-wal` or `-shm` sidecar) once you run separate. Back up `node.db`
before the first extract: until that copy exists, `node.db` is the
only key file.
<!-- claim: symbol-present node_db_wallet_exec engine/models/src/database_runtime_ops.c # wallet exec uses the bound connection -->

A new `wallet.db` is created mode 0600. On POSIX the same mode is
applied to its `-wal` and `-shm` sidecars.
<!-- claim: symbol-present wallet_db_sqlite_open contexts/wallet/modules/wallet/include/wallet/wallet_sqlite_db.h # new file is mode 0600 -->
## Stop, copy, extract, verify

Do this while the node is stopped. Extract opens `node.db` read-only,
but a running node is still the writer of that file.

1. Stop the node cleanly. From a second terminal in the same checkout,
   `z23 stop`. Stop a service unit before you touch its datadir.

2. Copy `node.db` and any `node.db-wal` or `node.db-shm` beside it to
   storage outside the datadir. Keep that copy until verify passes and
   you have booted once in separate mode.

3. Extract. `verify` defaults to true; pass it anyway. An existing
   `wallet.db` is refused (`WALLET_DB_EXISTS`) and `node.db` is left
   unchanged. Pass either `datadir` or both `node_db` and `wallet_db`,
   not both forms, and not the same path.

   ```sh
   z23 wallet db extract --datadir=<datadir> --verify=true
   ```

   A passing reply is `zcl.wallet_db_extract.v1` with `verified` true.
   `tables_extracted` counts wallet tables. `rows_copied` counts every
   copied row, including wallet-scoped state rows. On a parity miss
   the command deletes the `wallet.db` it just created, plus the
   `-wal` and `-shm` sidecars, and returns `WALLET_DB_PARITY_MISMATCH`.
   <!-- claim: symbol-present core.wallet.db.extract engine/composition/commands/core.def # offline copy, verify defaults to true -->

4. Verify the file you will boot. Both databases are opened read-only.
   Nothing is written. A passing reply is `zcl.wallet_db_verify.v1`
   with `parity_ok` true. A miss returns `WALLET_DB_PARITY_MISMATCH`
   and leaves both files as they were.

   ```sh
   z23 wallet db verify --datadir=<datadir>
   ```

   <!-- claim: symbol-present core.wallet.db.verify engine/composition/commands/core.def # read-only SHA3-256 parity -->
   <!-- claim: symbol-present wallet_db_verify_against_node_db contexts/wallet/modules/wallet/include/wallet/wallet_sqlite_verify.h # both files read-only, report only on exact parity -->
   <!-- claim: symbol-present WALLET_DB_PARITY_MISMATCH tools/command/native_wallet_db_ops.c # mismatch writes nothing -->

The same leaves accept `--input` JSON with `datadir` or with `node_db`
and `wallet_db`. `--verify=false` skips the post-extract check. Leave
verify on for this migration.

## Boot separate, then read the live mode

Start the node with `-walletdb=separate`. The flag is also read from
`<datadir>/z23.conf` as `walletdb=separate`. The command line wins.
The only accepted words are `shared` and `separate`. Any other word
refuses the start and does not open a database. Omitting the setting
stays shared.
<!-- claim: symbol-present args_resolve_wallet_db_mode engine/composition/src/args.c # conf and argv, unknown value refuses start -->

Separate boot attaches `wallet.db` before the wallet persistence layer
opens. If `wallet.db` is already there, it is opened and never
re-extracted: later wallet writes are not copied back into `node.db`.
If `wallet.db` is absent and `node.db` exists, boot extracts, checks
the SHA3-256 digest, and opens the verified file. If neither file
exists, boot creates an empty `wallet.db`. A prepare or bind failure
closes any `wallet.db` this boot opened, leaves `node.db` unbound, and
exits with `WALLET_DB_SEPARATE_PREPARE_FAILED`.
<!-- claim: symbol-present boot_wallet_db_separate_attach engine/composition/src/boot_wallet_db_separate.c # shared is a no-op; separate fails closed -->
<!-- claim: symbol-present wallet_db_separate_prepare contexts/wallet/modules/wallet/src/wallet_sqlite_prepare.c # existing wallet.db is never overwritten -->

On the running node, read `wallet_db_mode` from `getwalletinfo`. The
value is `separate` only when a physical `wallet.db` is bound.
Otherwise it is `shared`. Ask for the full view so paging cannot hide
the field:

```sh
z23 core wallet status --view=full
```

<!-- claim: symbol-present rpc_getwalletinfo contexts/wallet/controllers/src/wallet_controller.c # wallet_db_mode separate or shared from the live bind -->
<!-- claim: symbol-present core.wallet.status engine/composition/commands/core.def # native leaf bridges to getwalletinfo -->

## What fails closed, and how to roll back

- Parity is exact or the command fails. Verify never writes. Extract
  with the default verify removes an unverified file it created.
- A new `wallet.db` is mode 0600. Do not loosen that mode.
- Shutdown detaches `wallet.db` before it closes `node.db`. Detach
  unbinds the wallet connection, then closes the file. Shared shutdown
  does not open `wallet.db`.
  <!-- claim: symbol-present boot_wallet_db_separate_shutdown engine/composition/src/boot_services_shutdown.c # detach runs before node.db close -->
  <!-- claim: symbol-present boot_wallet_db_separate_detach engine/composition/src/boot_wallet_db_separate.c # unbind, then close wallet.db -->
- Do not hand-edit, vacuum, or delete `node.db` or `wallet.db` while
  the node is running. Stop first.
- There is no command that copies `wallet.db` back into `node.db`.

Roll back to shared only when `node.db` still holds the wallet you
mean to spend.

1. Stop the node.
2. Start it with `-walletdb=shared`, or with no `-walletdb` flag.
   Remove `walletdb=separate` from `z23.conf` if you wrote it there.
3. Confirm `wallet_db_mode` is `shared`.

Shared mode does not open `wallet.db`. It uses the wallet rows still
inside `node.db`, which are the rows from extract time. Writes made
after the separate boot live only in `wallet.db`. Keep that file. Do
not delete it to "clean up": the next `-walletdb=separate` boot would
extract again from the older `node.db` copy. If those later writes
must remain spendable, stay on `-walletdb=separate`.

## Tests

From a checkout, on isolated fixtures (these targets do not open a
live datadir):

```sh
make custody-check
make t-fast ONLY=test_wallet_db_separation
```

`custody-check` runs the custody set. That set includes
`test_wallet_db_separation`. The second command runs that group alone.
<!-- claim: symbol-present custody-check Makefile # custody set includes test_wallet_db_separation -->
<!-- claim: symbol-present test_wallet_db_separation Makefile # focused group name passed to t-fast -->
