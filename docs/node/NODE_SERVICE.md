<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Node service setup

Use this guide after building and testing the node. Service installation starts
a persistent node; use your intended datadir and a reviewed build. For a first
foreground run, see [Getting started](GETTING_STARTED.md).

## Linux systemd user service

The repository ships a `systemd --user` unit (a service managed by your
user account) and a one-time setup script; use them rather than
hand-writing a unit:

```bash
sudo bash platform/deploy/setup.sh              # one-time: installs the unit, enables linger
```

`platform/deploy/setup.sh` installs the
[tracked unit](../../platform/deploy/z23-node.service)
to `~/.config/systemd/user/z23-node.service` and enables
[`loginctl` linger](https://www.freedesktop.org/software/systemd/man/loginctl.html)
so the service survives logout/reboot. The unit already uses
`%h`-relative paths and the default ports and datadir, so it works unmodified
with a checkout at `~/zclassic23`. The [getting-started clone](GETTING_STARTED.md#build) creates `~/z23`
if run from your home directory; adjust all checkout paths in the unit,
including `ExecStartPre=`, `ExecStart=` and `ReadWritePaths=`, to match.
Before starting the service, build its launcher helper and reload the edited unit:

```sh
make zcl-nodectl
systemctl --user daemon-reload
systemctl --user start z23-node
systemctl --user status z23-node
```
Operator-specific flags
(a stable external IP, seed peers) go in `~/.config/zclassic23/env` — copy
[`platform/deploy/z23-node.env.example`](../../platform/deploy/z23-node.env.example) and edit
it; the unit sources this file optionally, so a fresh clone without it still
starts cleanly and syncs over clearnet. The unit does not request Tor by
default; it no longer needs to, because a full build starts Tor on its own.
`ZCL_TOR_FLAG=-tor` in that environment file is now redundant and harmless.
Readiness stays fail-closed: it waits for onion descriptor publication rather
than silently reporting a clearnet-only node as ready.

#### Migrating from the pre-rename `zclassic23.service` unit

The node unit is `z23-node.service`; earlier installs used `zclassic23.service`.
Both units use the same datadir (`~/.zclassic-c23`) and ports (8033 P2P, 18232
RPC), so only one may run. `make install`, `make deploy`, `zcl-nodectl
legacy-unit-check` and `platform/deploy/setup.sh` refuse to proceed while
`zclassic23.service` is active or enabled for the user, and change nothing.
Migrate the host in one deliberate window:

1. Record the old unit's state and drop-ins.

   ```bash
   systemctl --user show zclassic23.service -p ActiveState -p UnitFileState \
     -p FragmentPath -p DropInPaths -p MainPID | tee ~/z23-node-migration.before
   ls ~/.config/systemd/user/zclassic23.service.d/
   ```

2. Stop and disable the old unit.

   ```bash
   systemctl --user stop zclassic23.service
   systemctl --user disable zclassic23.service
   ```

3. Install the new unit. The install does not start it.

   ```bash
   make install          # or: sudo bash platform/deploy/setup.sh
   ```

4. Move the drop-ins. Use `mv -n` per file when `z23-node.service.d/` already
   exists, so nothing is overwritten.

   ```bash
   mkdir -p ~/.config/systemd/user/z23-node.service.d
   mv -n ~/.config/systemd/user/zclassic23.service.d/*.conf \
         ~/.config/systemd/user/z23-node.service.d/
   ```

   The environment file `~/.config/zclassic23/env` keeps its path.

5. Enable and start.

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now z23-node
   ```

6. Verify one node owns the ports and the datadir is unchanged.

   ```bash
   systemctl --user is-active z23-node
   systemctl --user show z23-node -p MainPID --value
   ss -ltnp | grep -E ':(8033|18232)\b'     # one listener per port, pid = MainPID
   zcl-nodectl status
   ```

7. Retire the renamed timers. Each `zclassic23-<name>.timer` became
   `z23-<name>.timer`; the old ones stay enabled until disabled.

   ```bash
   systemctl --user list-timers 'zclassic23-*' --no-pager
   systemctl --user disable --now zclassic23-<name>.timer    # per listed timer
   ```

Undo, while `~/z23-node-migration.before` still describes the old unit:

```bash
systemctl --user disable --now z23-node
mv -n ~/.config/systemd/user/z23-node.service.d/*.conf \
      ~/.config/systemd/user/zclassic23.service.d/
systemctl --user daemon-reload
systemctl --user enable --now zclassic23.service
```

The old unit file stays on disk until you remove it, so the undo needs no
reinstall.

## macOS LaunchAgent

Install the binary once, then use the provided LaunchAgent:

```bash
make install                              # default PREFIX=/usr/local; use ~/.local for rootless
make service-install                      # loads ~/Library/LaunchAgents/org.z23.zclassic.plist
launchctl list | grep org.z23.zclassic    # confirm it is loaded
```

Those Make targets are the checkout/development path. A verified
`darwin-arm64` release directory instead goes through the transactional native
installer:

```bash
tools/scripts/install_z23.sh --source=build/release/z23-darwin-arm64
```

That path verifies the closed manifest, refuses a node that does not stamp
`tor: full` (and, when the payload cannot run on this host, a missing
`z23.tor-stamp` sidecar), installs immutable generations under
`~/.local/lib/z23/generations/<sha256>` — each directory named by the exact
sha256 SHA256SUMS records for `z23`, the same digest `sha256sum -c --strict`
already verified the installed bytes against, never a hash of the manifest
file itself — switches `current` atomically, validates its plist with
`plutil`, uses `launchctl bootstrap`/`bootout`/`kickstart`, waits for typed
node readiness, qualifies the running image, and automatically restores
`last-good` if the candidate fails. `install_z23.sh --generation-status=<dir>`
reports that directory's provenance (`consistent`/`mismatch`) from the
installed tree alone. It operates on `~/.zclassic-c23`; use only with an
operator-approved release and datadir. The public download front door remains
disabled until the signed platform index and fresh-host acceptance in
[`docs/work/BOOTSTRAP_PLAN.md`](../work/BOOTSTRAP_PLAN.md) are complete.

`tools/scripts/install_z23.sh` also installs the Markdown documentation tree
(`docs/**/*.md` only) at `<prefix>/share/z23/docs`, replacing the previous copy
by rename, on Linux and macOS, so `z23 wiki` works outside a checkout. The tree
comes from the `docs/` directory of the checkout holding the script, or from
`Z23_INSTALL_DOCS_DIR`; a script fetched on its own installs none.

`make service-install` fails closed if `$(PREFIX)/bin/z23` is missing, so
run `make install` first or use `make dev-service-install` to run the node
straight from `build/bin/z23`. The LaunchAgent starts at login, restarts on
crash, and logs to `~/.zclassic-c23/z23.{stdout,stderr}.log`. Stop it with
`make service-uninstall` or `launchctl unload ~/Library/LaunchAgents/org.z23.zclassic.plist`.

Pass extra node flags through the service template with
`ZCL_SERVICE_EXTRA_FLAGS`. For a development machine that should cold-start
quickly from the clearnet snapshot seeds rather than crawling every historical
block body from P2P, use:

```bash
make dev-service-install ZCL_SERVICE_EXTRA_FLAGS="-allow-clearnet-snapshot-fetch"
```

This opts into unauthenticated clearnet seed downloads. Chunk hashes bind bytes
to the serving peer's manifest. The peer snapshot importer refuses heights
above its compiled checkpoint and checks the compiled UTXO commitment at that
checkpoint. See [Sync](SYNC.md) for trust and completeness limits.

<!-- claim: file-present engine/composition/src/boot_snapshot_import.c # peer snapshot checkpoint admission -->

Once you have another synced z23 node on your LAN or VPN, point this Mac at
its file service so z23 nodes help each other bootstrap. The file service
listens on TCP 18034 by default:

```bash
make dev-service-install ZCL_SERVICE_FILESERVICE_PEER="192.168.1.50:18034"
```

If you only know the node's P2P address, use `ZCL_SERVICE_CONNECT_PEER` or
`ZCL_SERVICE_ADDNODE_PEER`. With `-connect`, the node talks only to that peer
and derives a file-service seed from it. With `-addnode`, the node keeps its
normal peer discovery AND treats the named peer as a snapshot seed, so one
known-good z23 peer can bootstrap this Mac without isolating it:

```bash
make dev-service-install ZCL_SERVICE_CONNECT_PEER="192.168.1.50:8033"
# or, keep normal peers and also use this one as a snapshot seed:
make dev-service-install ZCL_SERVICE_ADDNODE_PEER="192.168.1.50:8033"
# or, seed from several known z23 peers at once:
make dev-service-install \
  ZCL_SERVICE_ADDNODE_PEERS="192.168.1.50:8033 192.168.1.51:8033"
```

A complete-state bundle targeting a canonical datadir with existing or
not-provably-empty chain state needs an intentional cutover opt-in:

```bash
make dev-service-install \
  ZCL_SERVICE_ADDNODE_PEER="192.168.1.50:8033" \
  ZCL_SERVICE_ENV_VARS="ZCL_DEPLOY_ALLOW_CANONICAL=1"
```

A provably empty canonical datadir can pass this lane gate without the variable.
It does not bypass bundle admission, chain binding or activation checks and
does not guarantee installation. A bundle refused solely by the owner gate
remains available for a later attempt.

<!-- claim: symbol-present icb_cutover_refusal engine/composition/src/consensus_state_install_runtime.c # canonical cutover lane gate -->

Use the tracked unit above rather than maintaining a separate unit template.
