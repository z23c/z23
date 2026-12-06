<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Getting started with Z23 — Your Personal Compute Network

Start your Personal Compute Network with Z23 by building and running a
ZClassic full node. Run it in the foreground and check its progress from
another terminal. Z23 is pre-v1. See [public-node acceptance](../quality/MVP.md) for
qualification criteria and limits. Keep a second mainnet node available.

## Build

Use LLVM Clang 23.1.6, GNU make and Git. Put Clang 23.1.6 first on `PATH`. See [LLVM 23.1.6](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.6).
The first build needs internet access to fetch pinned dependencies.
`make doctor` checks compiler readiness, submodules, Git identity, and the
Apache-2.0 contribution grant before checking the remaining build prerequisites.
It can report what to install before your compiler supports C23.
<!-- claim: symbol-present doctor Makefile # portable build-readiness entry point -->
Windows users should start at [Windows setup](WINDOWS.md);
macOS users should also read [the macOS build reference](../dev/BUILD.md#macos-build-and-check-host).

Confirm the version command reports exactly 23.1.6.

```sh
git clone --recurse-submodules https://github.com/z23c/z23.git
cd z23
clang --version
export ZCL_BOOTSTRAP_CC=clang VENDOR_CC=clang HOSTCC=clang
make CC=clang doctor
make -j4 CC=clang z23
```

For an existing non-recursive clone, initialize the pinned Tor source with
`git submodule update --init vendor/tor` before building. Build internals,
portable releases and development profiles live in [Building Z23](../dev/BUILD.md).
On a shared maintainer host, follow its admission policy and prefix heavy
commands with `devbuild --wait`.

<!-- claim: file-present .gitmodules # pinned Tor source submodule -->

## Run a node

<!-- claim: symbol-present main_bare_cli engine/entry/main.c # welcome menu -->
<!-- claim: symbol-present lab_run_program tools/command/native_lab_command.c # built-in C23 demo -->

Run `build/bin/z23` in a terminal for the welcome menu. On Linux, try
`build/bin/z23 lab run --demo` to run a small C23 program in the sandbox.

1. Start the node:

   ```sh
   build/bin/z23 start
   ```

   <!-- claim: symbol-present main_run_start engine/entry/main.c # foreground node entrypoint -->
   The node runs in the foreground and connects to mainnet.

2. In another terminal, enter the same checkout and check its status:

   ```sh
   build/bin/z23 status
   ```

   Check that chain height advances toward the network tip. If sync stalls,
   run `build/bin/z23 core sync diagnose`. See [the sync guide](SYNC.md)
   for bootstrap choices and [the operator runbook](../RUNBOOK.md) for
   symptom-based checks.

3. Stop the node from the second terminal:

   ```sh
   build/bin/z23 stop
   ```

### Where things live

| Item | Default |
|---|---|
| Chain, wallet and node state | `~/.zclassic-c23`; override with `-datadir=<dir>` |
| Settings | `z23.conf` inside the datadir; command-line flags take precedence |
| Logs | Foreground terminal; service logs depend on the service configuration |
| Node and CLI | `build/bin/z23` |

Use `build/bin/z23 ops logs` for diagnostics. Preserve wallet and node data
when changing builds or configuration.

### Syncing to the chain tip

See [Sync](SYNC.md) for the current bootstrap and peer-discovery procedure.

### Running as a durable service

[Node service setup](NODE_SERVICE.md) covers Linux systemd and macOS
LaunchAgents, service paths, installation and rollback.

#### Migrating from the pre-rename `zclassic23.service` unit

Use [the service migration procedure](NODE_SERVICE.md#migrating-from-the-pre-rename-zclassic23service-unit).
The old and new units share a datadir and ports; never run both.

## Connect more devices

After you've run your node, start building your Personal Compute Network.
Follow the [joining guide](../agent/FLEET_JOIN.md) to invite a device from
your manager, join on the new machine, and admit its record. Follow the
[fleet operator guide](../agent/FLEET.md) for pairing and supported routes.
Membership grants no remote execution, consensus, or wallet authority.
For builds and tests on authorized peers, follow the
[development compute walkthrough](../agent/FLEET_GUIDE.md#7-share-development-compute-with-any-ai-client).

<!-- claim: symbol-present fleet.join engine/composition/commands/fleet_enrol.def # machine enrolment -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def # authorized development jobs -->

## Run in development

A separate datadir does not isolate network traffic. To run a second mainnet
node, choose unused ports for all four listeners:

```sh
build/bin/z23 -datadir="$HOME/.zclassic-c23-dev" -port=8035 -rpcport=18234 \
    -fsport=18035 -httpsport=8445
```

Stop that instance using its matching datadir and RPC port:

```sh
build/bin/z23 -datadir="$HOME/.zclassic-c23-dev" -rpcport=18234 stop
```

For a local regtest fixture without external peer or Tor traffic, use an
unused datadir and ports, and pin connections to an unused loopback port:

```sh
build/bin/z23 -datadir="$HOME/.zclassic-c23-regtest" -regtest \
    -nolegacyimport -no-tor -port=39001 -rpcport=39002 \
    -fsport=39003 -httpsport=39004 -connect=127.0.0.1:39999
```

<!-- claim: symbol-present args_arm_ports engine/composition/src/args.c # independent listener port options -->

## Find the next command

```sh
build/bin/z23 discover help
build/bin/z23 wiki node
build/bin/z23 discover read node/SYNC.md --bytes=4096
```

The native command registry supplies current command schemas.
The [documentation map](../README.md) explains bounded reading and the
separate signed fleet wiki. Before changing source, read
[Contributing](../../.github/CONTRIBUTING.md) and run
`build/bin/z23 code guide <paths>` for applicable rules and focused tests.

For maintainer work, follow [the agent contract](../../AGENTS.md) and
[The Z23 way](../THE_Z23_WAY.md). Open [Developing](../dev/DEVELOPING.md)
for the procedure.

## Next steps

- [Proving parameters](../PARAMS.md): requirements for creating shielded transactions.
- [Explorer hosting](../BLOCK_EXPLORER_HOSTING.md): onion access, HTTPS and certificates.
- [Apps](../commons/PLUGIN_APPS.md#try-change-and-share-an-app): try, change and share an app.
- [Commons quickstart](../commons/C23_COMMONS_QUICKSTART.md): publish, fetch and reproduce a package.
- [How the node works](HOW_THE_NODE_WORKS.md): follow a block through validation and storage.

For source changes, select a registered group and run `make t-fast ONLY=<group>`;
[Contributing](../../.github/CONTRIBUTING.md) owns that workflow. Advanced node
references: [`docs/node/BOOTSTRAPPING.md`](BOOTSTRAPPING.md) for legacy imports;
`dumpstate reducer_frontier` for reducer detail. Maintainer-host observations
belong in [`docs/agent/HANDOFF.md`](../agent/HANDOFF.md).
