<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

<h1 align="center">Z23</h1>

<p align="center">
  <b>Open-source ISO C23 game development toolkit — with a modular 672-package C23 Commons, playable 3D demos, and an optional self-sovereign ZClassic full node.</b><br>
  Build native games with caller-owned memory, zero garbage collection, and standalone Apache-2.0 C23 libraries — no running blockchain node, wallet, account, or cloud service required.
</p>

<p align="center">
  <a href="#z23-live">Z23 Live</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#build-native-c23-games">Game Libraries</a> ·
  <a href="#feature-status">Feature Status</a> ·
  <a href="#what-z23-is">Architecture</a> ·
  <a href="docs/commons/GAME_TRUST_AND_EVIDENCE.md">Trust &amp; Evidence</a> ·
  <a href="#why-z23">Personal Compute</a> ·
  <a href="#connect-your-ai-to-a-local-app">AI &amp; MCP</a> ·
  <a href="#your-first-lab">C23 Lab</a> ·
  <a href="#run-a-node">ZClassic Node</a> ·
  <a href="#join-in">Contribute</a> ·
  <a href="docs/README.md">Docs</a>
</p>

<p align="center">
  <img src="docs/assets/z23-openworld-demo.webp" alt="Z23 native C23 3D OpenWorld preview showcase: personal VTOL jet sky flyover, Solstice laser battle exploding Sifter-07, Cyber-Coupe power drift, 256-coin embossed PBR coin pusher, 6-DOF pro bowling and Pip 720-degree gyro jump bowl, and living room with Pip-Z23 companion">
</p>

<p align="center">
  <i>Native C23 3D OpenWorld showcase (<code>make openworld</code>, backed by vendored <a href="vendor/raylib/LICENSE">raylib</a>): VTOL flyover · Solstice laser battle · Cyber-Coupe drift · 256-coin PBR coin pusher · 6-DOF bowling · Pip-Z23 living room. Default game target <code>make game</code> builds Sky Combat (single-player 3D flight with 4 AI pilots).</i>
</p>

> **Software made for you, not imposed on you.**
> Z23 is **Apache-2.0** for all project-owned code (third-party components such as vendored `raylib` retain their original licenses; see [`NOTICE`](NOTICE) and [`docs/ATTRIBUTIONS.md`](docs/ATTRIBUTIONS.md)). Start with a playable 3D demo, a standalone C23 Game SDK, or any individual library — the full ZClassic node, embedded Tor, and personal compute network are completely optional and stay decoupled from `apps/skycombat/` and the standalone game packages.

---

<a id="z23-live"></a>

## Z23 Live — Live C23 + GLSL 3D Game Creation (Project Redshift)

Double-click `z23-redshift.exe` and you are flying over an Alpine valley in under 10 seconds — **no command prompt, no blockchain node sync, no wallet, no account, and no compiler required** to watch, fly, or reshape the world live.

- **Four instant modes:** **WATCH** (live AI-vs-AI aerial pursuit), **PLAY** (fly immediately + the 90-second `VIADUCT PURSUIT` mission with **`[X]`** mid-flight aircraft swap), **CREATE** (in-game Live Creator Studio `[F2]`, live GLSL look/material shaders, live C23 gameplay hot-reload, `[F4]` AI assistant, and `[F6]` live asset swaps), and **LEARN** (guided first-five-minutes walkthrough).
- **Verified RTX 2080 SUPER performance:** `1080p60` (`1920x1080 @ 60 FPS`), **GPU `p95 = 5.81 ms`**, live C23 gameplay hot-reload without restarting the process or resetting the world (with automatic compile-error rollback and `[U]` one-action undo), continuous **48 kHz real-time procedural audio**, and **100% Apache-2.0** aircraft models (`Redshift.glb`, `Kestrel.glb`, `Propeller.glb`) paired with built-in Apache-2.0 procedural world and pilot geometry.

### Build & package Project Redshift

```sh
make -f apps/skycombat/skycombat.mk -j openworld
make -f apps/skycombat/skycombat.mk windows-preview
```

Full walkthrough (10-second launch, 30-second shader edit, 5-minute C23 hot-reload, AI tools, and live asset replacement): **[First Five Minutes with Z23 Live](docs/REDSHIFT_QUICKSTART.md)**.

### Core controls

| Key | Action |
| :--- | :--- |
| **`W` / `A` / `S` / `D`** or **Arrows** / **Mouse** | Pitch and roll flight controls |
| **`Shift`** or **`Space`** | Boost / afterburner |
| **`Tab`** · **`X`** · **`C`** | Toggle autopilot · Swap aircraft mid-flight · Cycle camera |
| **`B`** · **`E`** · **`R`** · **`M`** | Start `VIADUCT PURSUIT` · Easy assist · Reset · Mute audio |
| **`F2`** · **`F3`** · **`F4`** · **`F6`** · **`U`** | Live Creator Studio · Live C23 overlay · AI assistant · Hot-reload assets · One-action undo |
| **`Esc`** | Open mode menu (`WATCH` / `PLAY` / `CREATE` / `LEARN`) |

### Hardware requirements & honest preview limitations

- **Hardware:** Windows 10/11 x86-64 (or Linux x86-64), OpenGL 3.3 Core capable GPU, 4 GB+ RAM, and standard audio output.
- **No compiler needed for Watch, Play, or Live Creator Studio:** Editing `examples/live/world_look.glsl`, using `[F2]` Live Creator Studio, and hot-replacing assets work out of the box. Install LLVM/Clang (`winget install LLVM.LLVM` on Windows) when you want full live C23 gameplay editing in `examples/live/flight_rules.c`.
- **Trusted local C23 projects only:** Live C23 hot-reload compiles and loads native code in-process; never drop untrusted C source files into `examples/live/`.
- **Unsigned preview binary:** Prebuilt `z23-redshift.exe` preview bundles are currently unsigned, so Windows SmartScreen may show an "Unknown publisher" warning on first launch. Verify `SHA256SUMS.txt` or build directly from source.

---

<a id="quick-start"></a>

## Quick Start

Pick the fastest path for what you want to try first (zero node, wallet, or account setup needed for paths 1–3):

### 1. Build & play a native 3D C23 game from source

Requires a C23 compiler (`gcc 14+` or `clang` with `-std=c23`), GNU `make`, and a graphical display. On Linux, X11/OpenGL headers are vendored under `vendor/x11/` and loaded at runtime via XDL — **no system `-dev` packages needed**.

```sh
git clone https://github.com/z23c/z23.git
cd z23
make game
./build/bin/z23-skycombat
```

- **Controls:** Press **Enter** or fire to start, **WASD** or **arrow keys** to steer, **Left Shift** for throttle, **Space** to boost, **Left Ctrl** to fire guns, and **R** to restart.
- **Automated 120-frame self-check:** `./build/bin/z23-skycombat --qa-frames=120` (prints deterministic `state_digest` and frame timings; zero disk writes).
- **OpenWorld showcase preview:** `make openworld && ./build/bin/z23-openworld`.
- See [Sky Combat guide](docs/commons/GAME.md), [Game Engine developer hub](docs/commons/GAME_ENGINE.md), and [Windows setup](docs/node/WINDOWS.md).

### 2. Export the standalone C23 Game SDK (no node closure)

Generate a self-contained SDK directory and `.tar.gz` archive containing all 20 curated C23 game packages, 3 runnable examples (`01_hello_physics`, `02_software_frame`, and raylib-backed `03_moving_cube_window`), licenses, and a standalone `Makefile` that builds completely outside this repository:

```sh
make export-game-sdk
cd build/z23-game-sdk
make                  # builds & runs physics+replay and software-framebuffer examples
make test             # runs all 20 standalone package test suites + examples
make window-demo      # builds the 3D moving-cube window demo (vendored raylib)
```

Or compile any single package directly in your own C23 project with one command (no Makefile, no Z23 install):

```sh
p=contexts/commons/packages/zphysics
cc -std=c23 -O2 -I"$p/include" "$p/app/main.c" "$p"/src/*.c -lm -o physics-demo && ./physics-demo
```

### 3. Prebuilt Linux apps preview or full-node source build (optional)

- **Linux prebuilt apps preview (x86_64-v3, glibc 2.38+, no compiler or node required):** Open [z23.sh](https://z23.sh) in a browser or follow the SHA-256-pinned [app install guide](docs/node/INSTALL_APPS.md), then launch My Apps with:
  ```sh
  z23 app library --app_profile=desktop   # uses the saved desktop profile app datadir
  ```
- **Full Z23 source installer (Linux & macOS, inspectable before running):** Review [install_from_source.sh](platform/packaging/install/install_from_source.sh) (the [prebuilt binary bootstrap shim](platform/packaging/install/install.sh) is still awaiting publication), or follow [Getting Started](docs/node/GETTING_STARTED.md#build):
  ```sh
  curl -fsSL https://z23.sh -o install_from_source.sh && less install_from_source.sh && sh install_from_source.sh
  ```

<!-- claim: symbol-present app.library engine/composition/commands/apps.def # app library -->
<!-- claim: file-present platform/packaging/install/install_from_source.sh # source-build installer -->
<!-- claim: file-present platform/packaging/install/install.sh # prebuilt binary bootstrap shim -->
<!-- claim: symbol-present game apps/skycombat/skycombat.mk # playable 3D game target -->
<!-- claim: symbol-present export-game-sdk Makefile # standalone C23 game SDK target -->

---

<a id="build-native-c23-games"></a>

## Build Native C23 Games & Reusable Libraries

Every curated game package is pure ISO C23 with explicit caller-owned buffers (no garbage collector, zero external dependencies beyond libc/`-lm`), and compiles cleanly under `-std=c23 -O2 -Wall -Wextra`. Browse all 20 verified runnable examples in [**Best 20 Game Development Packages**](docs/commons/BEST_20_GAME_PACKAGES.md) or explore all 672 package directories in [`contexts/commons/packages/`](contexts/commons/packages/).

| Package | What it solves | Runnable example | Status |
| :--- | :--- | :--- | :--- |
| [`zphysics`](contexts/commons/packages/zphysics/) | Rigid bodies, contacts, restitution, broadphase | [`app/main.c`](contexts/commons/packages/zphysics/app/main.c) | 0-warning standalone, deterministic across Linux & Windows |
| [`zcollision`](contexts/commons/packages/zcollision/) | GJK/EPA, raycasts, TOI, convex overlap | [`app/main.c`](contexts/commons/packages/zcollision/app/main.c) | 0-warning standalone |
| [`zcloth`](contexts/commons/packages/zcloth/) | XPBD cloth with wind, self-contact, tearing | [`app/main.c`](contexts/commons/packages/zcloth/app/main.c) | 0-warning standalone |
| [`zanim`](contexts/commons/packages/zanim/) | Skeletal pose sampling and vertex skinning | [`app/main.c`](contexts/commons/packages/zanim/app/main.c) | 0-warning standalone |
| [`zcharacter`](contexts/commons/packages/zcharacter/) | Kinematic capsule controller & obstacle resolution | [`app/main.c`](contexts/commons/packages/zcharacter/app/main.c) | 0-warning standalone |
| [`zrender`](contexts/commons/packages/zrender/) | Caller-owned software framebuffer rasterizer (distinct from `raylib`) | [`app/main.c`](contexts/commons/packages/zrender/app/main.c) | 0-warning standalone |
| [`zterrain`](contexts/commons/packages/zterrain/) | Heightfield generation, erosion, and raycasting | [`app/main.c`](contexts/commons/packages/zterrain/app/main.c) | 0-warning standalone |
| [`zaudio`](contexts/commons/packages/zaudio/) | Voice mixing, looping, and clip resampling | [`app/main.c`](contexts/commons/packages/zaudio/app/main.c) | 0-warning standalone |
| [`zreplicate`](contexts/commons/packages/zreplicate/) | Entity state snapshot & delta codec | [`app/main.c`](contexts/commons/packages/zreplicate/app/main.c) | 0-warning standalone (codec component) |
| [`zreplay`](contexts/commons/packages/zreplay/) | Fixed-tick input recording & checksum replay | [`app/main.c`](contexts/commons/packages/zreplay/app/main.c) | 0-warning standalone, deterministic across Linux & Windows |

Also highlighted in the Commons: [`zmath`](contexts/commons/packages/zmath/) · [`zobjmesh`](contexts/commons/packages/zobjmesh/) · [`zmesh`](contexts/commons/packages/zmesh/) · [`zmaterial`](contexts/commons/packages/zmaterial/) · [`zweather`](contexts/commons/packages/zweather/) · [`zinput`](contexts/commons/packages/zinput/) · [`zcamera`](contexts/commons/packages/zcamera/) · [`zhud`](contexts/commons/packages/zhud/) · [`zsession`](contexts/commons/packages/zsession/) · [`zplaytest`](contexts/commons/packages/zplaytest/) · [`zpuppetmotion`](contexts/commons/packages/zpuppetmotion/) · [`zcoinpush`](contexts/commons/packages/zcoinpush/) · [`zvirtualmesh`](contexts/commons/packages/zvirtualmesh/).

Start with the [Game Engine developer hub](docs/commons/GAME_ENGINE.md), run all 20 demos in one shell loop via [Best 20 Game Development Packages](docs/commons/BEST_20_GAME_PACKAGES.md), or read the [Trust, Privacy & Verification Evidence FAQ](docs/commons/GAME_TRUST_AND_EVIDENCE.md) (disk writes, network audit, licenses, and repeatable benchmarks).

<!-- claim: file-present contexts/commons/packages/zpuppetmotion/zcode-package.json # humanoid puppeteering package -->
<!-- claim: file-present contexts/commons/packages/zcoinpush/zcode-package.json # 3D coin pusher physics package -->
<!-- claim: file-present contexts/commons/packages/zvirtualmesh/zcode-package.json # virtual mesh package -->

---

<a id="feature-status"></a>

## Feature Status & Honest Scope

| Area | Current state on `main` |
| :--- | :--- |
| **Sky Combat (`make game`)** | Playable single-player 3D aerial combat with 4 AI aircraft, single camera view, `--qa-frames=N`, and `--agent-stdio`. Uses vendored [`raylib`](vendor/raylib/LICENSE) for rendering/windowing. |
| **OpenWorld (`make openworld`)** | Separate opt-in showcase preview binary in `apps/skycombat/` (VTOL, Cyber-Coupe, Coin Pusher, Bowling). |
| **Standalone Game SDK** | Generated via `make export-game-sdk`; verified external builds and 20/20 package test suites pass on Linux (Clang 23.1 & GCC 14.2) and Windows (GCC 16.2 & Clang 22.1) with zero node/wallet closure. |
| **Networking & Multiplayer** | `zsession`, `zreplicate`, `znetplay`, and authenticated [`gamelink`](docs/node/GAMELINK.md) primitives exist; **integrated two-host Sky Combat multiplayer is in progress** and not wired into `z23-skycombat` yet. |
| **Deterministic Replay** | Simulation compiled with `-ffp-contract=off`. Exact state equality is verified under measured conditions (Sky Combat 120-frame `state_digest` matches across tested Linux Clang and Windows GCC hosts; individual math-library calls such as `zterrain` can still vary across host `libm`). |
| **Desktop Platforms** | **Linux x86-64** and **Windows x86-64** verified from source (zero Linux `-dev` deps; zero Windows MinGW DLL deps). **macOS ARM64** recipe is present and pending fresh clean-host qualification. |

See [Game Trust, Privacy & Verification Evidence](docs/commons/GAME_TRUST_AND_EVIDENCE.md) for exact hashes, timings, offline/disk/socket behavior, and known limitations.

---

<a id="what-z23-is"></a>

## What Z23 Is (Full Architecture)

| Layer | Where it lives | What it provides |
| :--- | :--- | :--- |
| **C23 Game Toolkit & Commons** | [`contexts/commons/packages/`](contexts/commons/packages/) | 672 modular, caller-owned ISO C23 package directories covering physics, collision, cloth, animation, software rendering, terrain, audio, replay, playtesting, and replication codecs. |
| **Playable 3D Game Showcase** | [`apps/skycombat/`](apps/skycombat/) | Standalone native 3D flight (`make game`) and open-world (`make openworld`) programs in C23 backed by vendored `raylib`. Strictly decoupled from `core/` and `engine/`. |
| **Optional ZClassic Full Node & Wallet** | [`core/`](core/) · [`engine/`](engine/) | Sealed consensus truth (`core/MANIFEST.sha3`), P2P chain sync, transparent & shielded wallet custody, and embedded Tor in one self-contained binary. |
| **Optional Personal Compute & AI Tooling** | [`platform/`](platform/) · [`cognition/`](cognition/) · [`tools/`](tools/) | Machine pairing, distributed builds/tests, local MCP server (`z23 mcp serve`), confined C23 lab (`z23 lab run`), and native verification gates. |

---

<a id="why-z23"></a>
<a id="north-star"></a>

## Optional Ecosystem — Personal Compute, AI & Full Node

<p align="center">
  <img src="docs/assets/z23-personal-compute-network.jpg" alt="Z23: You already own the hardware. Put it to work. Connect your computers, run jobs in parallel, and stay in control — your personal compute network with built-in capability comparison">
</p>

Beyond offline game development, Z23 includes a self-sovereign ZClassic full node, embedded Tor, confined C23 lab, and personal compute tooling built under strict consensus, custody, and verification gates.

| Available today | In progress (pre-v1) |
| :--- | :--- |
| Native 3D C23 game showcase, standalone Game SDK (`make export-game-sdk`), and 20 verified standalone game libraries | Integrated two-host peer-to-peer multiplayer inside Sky Combat |
| Live machine vitals and peer-directed builds & tests (`z23-dev dev fleet job`) | Automatic CPU load balancing and model-run placement across devices |
| Personal & managed machine pairing, host tunnels with post-quantum key exchange on supported routes, a `zcc` compile cache shared by local builds, and verification queues | Full device parity across macOS, Windows, and phones |
| Confined C23 lab (`z23 lab run`, Linux), peer-to-peer app publication, ZClassic full node with transparent & shielded wallet custody and embedded Tor | Prebuilt binary bootstrap publication for `z23.sh` and full 8/8 public-node MVP qualification |

See [MVP status](docs/quality/MVP.md) for what is verified on `main`, [architecture roadmap](docs/agent/VISION.md) for what is ahead, and [build and cache guide](docs/dev/BUILD.md) for local caching.

<!-- claim: symbol-present ops.mesh.pair.plan engine/composition/commands/ops.def # machine pairing -->
<!-- claim: symbol-present check-zcc-cache Makefile # shared compile cache -->
<!-- claim: symbol-present dev.land.submit engine/composition/commands/dev.def # candidate verification queue -->

---

<a id="pair-your-machines"></a>

## Pair Your Machines in Two Steps

Start each node with Noise transport enabled, generate a confined compile grant on the reachable inviter, and join from your second computer:

```sh
# On both computers
z23 start -noisetransport=1

# On computer A (reachable inviter)
z23 pair invite --allow=compile

# On computer B (copy the token privately)
z23 pair join --token <token>

# Verify paired machines
z23 machines
```

The `--allow=compile` grant permits confined C23 compilation without shell access. See [pairing prerequisites](docs/agent/FLEET_JOIN.md#pair-two-personal-computers).

<!-- claim: symbol-present ops.mesh.pair.invite engine/composition/commands/ops.def # personal pairing invite -->
<!-- claim: symbol-present ops.mesh.pair.join engine/composition/commands/ops.def # personal pairing join -->
<!-- claim: symbol-present ops.mesh.machines engine/composition/commands/ops.def # paired machines -->

<details>
<summary><b>Managed fleet enrollment &amp; distributed build/test dispatch</b></summary>

1. On the manager computer, invite a machine:
   ```sh
   z23 fleet invite --name=<name> --datadir=<node-datadir>
   ```
   Follow the [joining guide](docs/agent/FLEET_JOIN.md) to set up the second machine, then run the printed `z23 fleet join` command on it.
2. Back on the manager, admit the returned receipt and inspect the roster:
   ```sh
   z23 fleet admit <receipt> --datadir=<node-datadir>
   z23 fleet machines --datadir=<node-datadir>
   ```
3. Check live capacity and dispatch independent builds or registered test groups to different authorized peers in parallel with `z23-dev dev fleet job`. An AI client you authorize can use the same workflow.

See the [fleet operator guide](docs/agent/FLEET.md) and the [development compute walkthrough](docs/agent/FLEET_GUIDE.md#7-share-development-compute-with-any-ai-client).

</details>

<!-- claim: symbol-present fleet.invite engine/composition/commands/fleet_enrol.def # invite a machine -->
<!-- claim: symbol-present fleet.join engine/composition/commands/fleet_enrol.def # join from the new machine -->
<!-- claim: symbol-present fleet.admit engine/composition/commands/fleet_enrol.def # admit the machine record -->
<!-- claim: symbol-present fleet.vitals.table engine/composition/commands/fleet.def # live machine capacity observations -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def # authorized development jobs -->

---

<a id="connect-your-ai-to-a-local-app"></a>

## Connect Claude Code, Codex, or Any AI

Point your MCP client at Z23's built-in local stdio server:

```json
{
  "mcpServers": {
    "z23": {
      "command": "z23",
      "args": ["mcp", "serve"]
    }
  }
}
```

Then discover every available command:

```sh
z23 discover onboard
```

Use the [local MCP client setup](docs/agent/AGENT_API.md#local-mcp-adapter) to scope access to your checkout or app data.

<!-- claim: symbol-present discover.onboard engine/composition/commands/root.def # first-run command discovery -->
<!-- claim: symbol-present zcl_mcp_serve_main tools/mcp/mcp_serve.c # local stdio MCP server -->

---

<a id="your-first-lab"></a>
<a id="extend-z23"></a>

## Run the Confined C23 Lab

On Linux, compile and run the example C23 program inside a sandbox right from the checkout:

```sh
build/bin/z23 lab run --demo
```

- [Write and test your own C23 program](docs/dev/LAB.md) in the sandbox with reproducible receipts.
- [Package and share it peer to peer](docs/commons/C23_COMMONS_QUICKSTART.md) through the C23 Commons.

<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # one-file lab entry point -->
<!-- claim: symbol-present app.publish engine/composition/commands/apps.def # peer-to-peer app publication -->

---

## Run a node

Verify the ZClassic chain yourself with transparent and shielded wallet custody and embedded Tor. [Build Z23 from source](docs/node/GETTING_STARTED.md), then run:

```sh
build/bin/z23 start      # start the full node
build/bin/z23 status     # inspect sync, peers, and health (in a second terminal)
build/bin/z23 stop       # clean shutdown
```

Run `build/bin/z23` with no arguments in a terminal for the interactive welcome menu.

- **Sync diagnostics:** `build/bin/z23 core sync diagnose`
- **Recent blockers:** `build/bin/z23 ops logs --pattern='blocker'`
- **Explore the native command registry:** `build/bin/z23 discover help`

---

<a id="join-in"></a>

## Contribute in 60 Seconds

Z23 improves itself in the open: contributors and AI workers propose focused slices, an independent reviewer checks each one, and only verified work lands.

```sh
make dev-bin                                                               # fast developer binaries
build/bin/z23 fleet contrib agree --name="Your Name" --accept_apache_2_0=true
make t-list                                                                # list registered test groups
make t-fast ONLY=<group>                                                   # run one focused group
```

- **Pick a starter task:** [Volunteer cards](docs/work/VOLUNTEER_CARDS.md)
- **Follow the walkthrough:** [60-second volunteer quickstart](.github/CONTRIBUTING.md#60-second-volunteer-quickstart)
- **Read the agent & maintainer contract:** [AGENTS.md](AGENTS.md) · [Developing](docs/dev/DEVELOPING.md)
- **Security disclosures:** [SECURITY.md](.github/SECURITY.md)
- **Talk to us:** [Z23 Chat on Telegram](https://t.me/z23_chat)

---

<a id="license"></a>

<p align="center">
  <b>100% Permissive Open Source — <a href="LICENSE">Apache-2.0</a></b> (vendored components retain their upstream licenses)<br>
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/commons/GAME_TRUST_AND_EVIDENCE.md">Trust &amp; Evidence</a> ·
  <a href="docs/dev/CONTRIBUTORS.md">Contributors</a> ·
  <a href="docs/ATTRIBUTIONS.md">Attributions</a> ·
  <a href="docs/quality/MVP.md">Pre-v1 Status</a> ·
  <a href="LICENSE">License</a> ·
  <a href="NOTICE">Notices</a>
</p>
