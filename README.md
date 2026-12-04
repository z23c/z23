<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Z23 — Your Personal Compute Network

**Connect · Share · Build · Run**

**CONNECT • SHARE • BUILD • RUN | FREE • OPEN SOURCE • C23 NATIVE**

<a id="why-z23"></a>
<a id="north-star"></a>

## Why Z23

The 1000x killer-app vision: one self-contained, zero-dependency C23 binary
uniting four sovereign pillars across Linux, macOS and Windows:

1. **Sovereign Money & Privacy:** a full ZClassic consensus node, transparent
   and shielded wallet custody, and embedded Tor.
2. **Self-Evolving P2P C23 Software Factory & Commons:** a content-addressed
   P2P source/package swarm, deterministic local and cross-architecture builds,
   and AI-assisted `wiki`, `lab` and `card` loops without central app stores,
   registries or cloud gatekeepers.
3. **100-Year Hash-Only Post-Quantum Trust:** FIPS 205 SLH-DSA and SHA3
   authentication with exact source identity, designed for verification decades
   from now; a longevity target, not a century-long security guarantee.
4. **Zero-Dependency Native GUI & Open Economic Loop:** a fast native desktop
   UI and P2P work, review, reproduction and patronage receipts so humans and
   AI agents can build, verify and reward open software directly.

These are architectural North Star targets, not a claim that the complete
system is verified today. See [Development system vision](docs/agent/VISION.md)
for current evidence and remaining gaps.

<a id="connect-your-ai-to-a-local-app"></a>

**Vibe code anywhere faster. Put idle CPU on your devices to work with Z23.**

The goal is to put idle CPU on your PC, Mac, laptop, server, mini PC, and
phone to work. Run independent jobs in parallel for faster builds, tests,
and AI runs while keeping your code, data, and control. Build software made
for you, not imposed on you.

**Available today.** Check live machine vitals and choose authorized peers
to run builds and tests. Use the confined C23 lab to try your code and share
apps peer to peer. Z23 also includes a ZClassic full node with a shielded
wallet and embedded Tor. The fleet tools support pairing and joining
machines, host tunnels with post-quantum key exchange on supported routes,
a `zcc` compile cache shared by local builds, and distributed build and
verification queues.

<!-- claim: symbol-present ops.mesh.pair.plan engine/composition/commands/ops.def # machine pairing -->
<!-- claim: symbol-present app.publish engine/composition/commands/apps.def # peer-to-peer app publication -->
<!-- claim: symbol-present check-zcc-cache Makefile # shared compile cache -->
<!-- claim: symbol-present dev.land.submit engine/composition/commands/dev.def # candidate verification queue -->
<!-- claim: symbol-present fleet.vitals.table engine/composition/commands/fleet.def # live machine vitals -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def # peer-directed builds and tests -->
<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # confined C23 lab -->

**In progress (pre-v1).** Automatic CPU load balancing across devices, full
device parity across Mac, Windows, and phones,
and full 8/8 public-node MVP qualification, including the sustained soak
and exact chain parity, are still in progress. Consensus parity, wallet
custody, and public-node health come first. See the
[fleet operator guide](docs/agent/FLEET.md),
[build and cache guide](docs/dev/BUILD.md), and
[public-node MVP criteria](docs/quality/MVP.md).

## Start here

### Connect your devices

1. On the manager computer, run
   `z23 fleet invite --name=<name> --datadir=<node-datadir>`. Follow the
   [joining guide](docs/agent/FLEET_JOIN.md) to set up the second machine.
2. Run the printed `z23 fleet join` command on the device you're adding.
3. Back on the manager, run `z23 fleet admit <receipt> --datadir=<node-datadir>`
   with the receipt from the new machine. Check the roster with
   `z23 fleet machines`. For pairing and supported routes, see the
   [fleet operator guide](docs/agent/FLEET.md).

<!-- claim: symbol-present fleet.invite engine/composition/commands/fleet_enrol.def # invite a machine -->
<!-- claim: symbol-present fleet.join engine/composition/commands/fleet_enrol.def # join from the new machine -->
<!-- claim: symbol-present fleet.admit engine/composition/commands/fleet_enrol.def # admit the machine record -->

### Put idle machines to work

Check live vitals, pick an authorized peer, and submit a build or registered
test group with `z23-dev dev fleet job`. Give independent jobs to different
peers so they can run in parallel. An AI client you authorize can use the
same workflow for its build and test runs. Automatic placement of model
runs is a product goal. Follow the
[development compute walkthrough](docs/agent/FLEET_GUIDE.md#7-share-development-compute-with-any-ai-client)
for the job commands and receiver requirements.

<!-- claim: symbol-present fleet.vitals.table engine/composition/commands/fleet.def # live machine capacity observations -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def # authorized development jobs -->

### Try an app

[Install Sky Combat](docs/node/INSTALL_APPS.md) to play without running a node. Open **My Apps** to [change the game and share your version](docs/commons/PLUGIN_APPS.md#try-change-and-share-an-app).

<a id="your-first-lab"></a>
<a id="join-in"></a>
<a id="extend-z23"></a>

### Run the C23 lab

On Linux, run the example C23 program from the checkout:

```sh
build/bin/z23 lab run tests/fixtures/lab/hello.c
```

[Write and test your own program](docs/dev/LAB.md). [Package and share it](docs/commons/C23_COMMONS_QUICKSTART.md). To change the node itself, [follow the contributor guide](.github/CONTRIBUTING.md).

Build the development tools with `make dev-bin`. `make t-list` lists every registered group for focused tests.

<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # one-file lab entry point -->

<a id="run-a-node"></a>

### Run your own ZClassic full node

Verify the chain yourself. [Build Z23 from source](docs/node/GETTING_STARTED.md)
and start the node from the checkout.

```sh
build/bin/z23
```

In a second terminal, run `build/bin/z23 status`. Run `build/bin/z23 stop` when you finish.

If sync stalls, run `build/bin/z23 core sync diagnose`. Find recent blockers with `build/bin/z23 ops logs --pattern='blocker'`. Explore the native command registry with `build/bin/z23 discover help`.

<a id="license"></a>

[Documentation](docs/README.md) · [Pre-v1 status](docs/quality/MVP.md) · [License](LICENSE) · [Notices](NOTICE)
