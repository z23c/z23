<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Z23

Z23 is a ZClassic full node and a C23 software lab. Run a node to verify the blockchain yourself. Use the lab to build, test, and share apps.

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

## Start here

### Try an app

[Install Sky Combat](docs/node/INSTALL_APPS.md) to play without running a node. Open **My Apps** to [change the game and share your version](docs/commons/PLUGIN_APPS.md#try-change-and-share-an-app).

### Run a node

[Build Z23 from source](docs/node/GETTING_STARTED.md). From the checkout, start the node.

```sh
build/bin/z23
```

In a second terminal, run `build/bin/z23 status`. Run `build/bin/z23 stop` when you finish.

If sync stalls, run `build/bin/z23 core sync diagnose`. Find recent blockers with `build/bin/z23 ops logs --pattern='blocker'`. Explore the native command registry with `build/bin/z23 discover help`.

<a id="your-first-lab"></a>
<a id="join-in"></a>

### Extend Z23

On Linux, run the example C23 program from the checkout:

```sh
build/bin/z23 lab run tests/fixtures/lab/hello.c
```

[Write and test your own program](docs/dev/LAB.md). [Package and share it](docs/commons/C23_COMMONS_QUICKSTART.md). To change the node itself, [follow the contributor guide](.github/CONTRIBUTING.md).

Build the development tools with `make dev-bin`. `make t-list` lists every registered group for focused tests.

<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # one-file lab entry point -->

<a id="license"></a>

[Documentation](docs/README.md) · [Pre-v1 status](docs/quality/MVP.md) · [License](LICENSE) · [Notices](NOTICE)
