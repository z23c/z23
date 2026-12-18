<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Build a native 3D game in C23

Fly through a city, finish a 15-second match, then put the controls
in a script. Use that same executable to capture a frame after exactly
60 simulation ticks. For a game of your own, start with a character
controller, a physics solver or a replay recorder.

## 60-second quickstart

Open a terminal at the repository root with a C23 compiler, make and
a working graphical display. The first build can take longer than a minute.

```sh
make game
./build/bin/z23-skycombat
```

Press **Enter** to start. Steer with the **arrow keys**, hold **Left Shift**
for throttle and press **Space** to boost. Press **R** after the result
to play again. You control one aircraft alongside four computer pilots.

The [game build recipe](../../apps/skycombat/skycombat.mk) includes the
renderer sources. You can skip installing a separate game development kit
or running a node. See the [build guide](../dev/BUILD.md) for host tools.

<!-- claim: symbol-present game apps/skycombat/skycombat.mk # playable build target -->
<!-- claim: symbol-present match_state_restart apps/skycombat/src/game_match_reset.c # match restart -->

[Try the ten-minute walkthrough](#your-first-10-minutes) ·
[Choose a subsystem](#2-compose-small-packages) ·
[Check platform requirements](#developer-faq)

## Six reasons to build here

### 1. Ship a native executable

Keep the simulation in C23. Use caller-owned arrays for bodies and
contacts so you can budget memory without a garbage collector.
Run the simulation at a fixed rate and choose the display rate separately.
The showcase offers 120 Hz rendering over a 60 Hz simulation in interactive
mode. Actual frame rate depends on the display and workload.

Build one game executable per platform. The native window and graphics
interfaces still come from the host. Check the [platform notes](GAME.md#build-and-run)
before moving the binary to another machine.

<!-- claim: symbol-present SKYCOMBAT_HOST_LIBS apps/skycombat/skycombat.mk # platform link inputs -->

### 2. Compose small packages

Browse [672 package directories](../../contexts/commons/packages/) or start
with the [Best 20 Game Development Packages](BEST_20_GAME_PACKAGES.md)
(verified standalone C23 compile-and-run catalog). To export those 20 packages,
starter examples, and vendored windowing closure as a standalone archive with
no node/wallet dependencies, run `make export-game-sdk`.
Pick a row for the next behavior you want to see. Each link opens the
package source, with its own instructions and examples.

| Subsystem | Start with | First experiment |
|---|---|---|
| Math | [zmath](../../contexts/commons/packages/zmath/) | Check for overflow when computing a buffer size. |
| Rendering and geometry | [zvirtualmesh](../../contexts/commons/packages/zvirtualmesh/) | Change the screen-space error limit and count selected clusters. |
| Distant scenery | [zhlod](../../contexts/commons/packages/zhlod/) | Group distant objects into larger proxies. |
| Physics and simulation | [zphysics](../../contexts/commons/packages/zphysics/) | Drop a sphere onto a box and vary restitution. |
| Characters | [zcharacter](../../contexts/commons/packages/zcharacter/) | Move a capsule into an obstacle and inspect the final position. |
| Animation | [zmotionmatch](../../contexts/commons/packages/zmotionmatch/) | Search for a pose and lock a planted foot. |
| Cinematics | [zsequencer](../../contexts/commons/packages/zsequencer/) | Cross-fade two cameras and time a speech bubble. |
| Audio | [zaudio](../../contexts/commons/packages/zaudio/) | Move a looping sound away from the listener. |
| World persistence | [zdatastore](../../contexts/commons/packages/zdatastore/) | Version a saved world value. |
| Streaming | [zasset](../../contexts/commons/packages/zasset/) and [zchunknet](../../contexts/commons/packages/zchunknet/) | Pin visible assets and estimate the cost of the next transfer. |
| Networking | [zsession](../../contexts/commons/packages/zsession/) and [zreplicate](../../contexts/commons/packages/zreplicate/) | Create a lobby and encode a changed transform. |
| Cryptography | [zsha256](../../contexts/commons/packages/zsha256/) | Hash an asset before and after a one-byte edit. |
| Testing and replay | [zplaytest](../../contexts/commons/packages/zplaytest/) and [zreplay](../../contexts/commons/packages/zreplay/) | Record a turn and compare state hashes on replay. |

For a character prototype, feed input to the controller, use its resolved
position to select a pose, then draw the result. Record the input before
the update so you can repeat a bad landing without touching the keyboard.

<!-- claim: file-present contexts/commons/packages/zcharacter/zcode-package.json # character package -->
<!-- claim: file-present contexts/commons/packages/zreplicate/zcode-package.json # replication package -->

### 3. Change a display during play

Try the [pinned display example](GAME.md#pinned-data-only-hud). Load the
sample red square with both pin options. Press **F7** to compare it with
the built-in display. Edit the part, update its pin and press **F6** to
reload. A rejected reload leaves the previous recipe available.

Use this three-layer design when planning a larger project. The branches
show separate mechanisms you can study in the tree.

```text
Frozen host shell       owns the window, simulation clock and state
    |
    +-- Asset chunks    check the signed revision and content root
    |
    +-- C23 capsule     admit a trusted replacement between calls
                        borrow -> call -> release -> allow swap
```

The live display accepts inert data. The separate [native loader](../../apps/skycombat/part/elf_load.h)
pins the active generation during a borrow. A swap during that call
fails. A failed replacement keeps the current generation. Run only trusted
native code. The loader provides no execution sandbox.

Measure verification and swap time separately on your target machine.
For a sub-millisecond budget, include failed admissions in the measurements.

<!-- claim: symbol-present sky_elf_part_call_begin apps/skycombat/part/elf_load.h # generation borrow -->
<!-- claim: symbol-present sky_elf_part_load apps/skycombat/part/elf_load.h # native part admission -->

### 4. Give a coding assistant a repeatable test

Ask for one C23 file with a movement rule and a failing exit code if
the final position changes. Run it in the confined lab. Give the assistant
the receipt and the expected position so it can check its own edit.

For a visual change, use `--agent-stdio` to observe, step and capture.
Use `--qa-frames` in a separate run to check that rendering completes.
Keep a reference frame for visual comparison.

<!-- claim: symbol-present sky_agent_run apps/skycombat/src/agent_session.c # scripted session -->

### 5. Share content peer to peer

Keep large `.glb`, `.wav` and `.mp4` files outside version control.
Record content identifiers in your project and fetch the corresponding
bytes when needed. Check the digest before handing bytes to a decoder.

The [signed chunk header](../../contexts/commons/modules/plugin/include/plugin/plugin_chunk_head.h)
binds a part name, revision and chunk root. It uses SHA3-256 and an
[SLH-DSA signature under FIPS 205](../../platform/modules/slhdsa/README.md).
Pin the publisher you expect. A valid signature from an arbitrary key
only tells you which key signed the record.

Use the [package workflow](C23_COMMONS_QUICKSTART.md) to share source
and reproducible builds directly with peers. Game traffic needs its own
transport and synchronization policy.

<!-- claim: symbol-present plugin_chunk_head_sign contexts/commons/modules/plugin/include/plugin/plugin_chunk_head.h # signed part revisions -->

### 6. Replay the input that exposed a bug

Save the seed, build revision and ordered input requests together.
In the showcase, `-ffp-contract=off` keeps multiply and add operations
separate in simulation code. Use the same build and fixed tick count
when comparing two runs.

Find the first tick where state hashes differ. Check the input and state
immediately before that tick. Compare images separately so a graphics
driver difference does not obscure a simulation regression.

See the [model tests](../../tests/harness/src/test_skycombat_models.c)
for examples that exercise the simulation without opening a window.

<!-- claim: symbol-present SKYCOMBAT_SIM_FP_FLAGS apps/skycombat/skycombat.mk # simulation compiler flags -->
<!-- claim: symbol-present test_skycombat_models tests/harness/src/test_skycombat_models.c # model tests -->

## Your first 10 minutes

### Step 1. Render 120 frames

Run this from the root after the quickstart.

```sh
./build/bin/z23-skycombat --qa-frames=120
```

Expect the window to close with exit status zero after 120 rendered
frames. Closing it early fails the check. On a machine with a virtual
display runner and compatible graphics support, use this command instead.

```sh
xvfb-run -a ./build/bin/z23-skycombat --qa-frames=120
```

This checks that the game finishes rendering. Inspect a capture to judge
whether the scene looks right.

### Step 2. Test a jump in one file

Use the [confined lab](../dev/LAB.md) on a supported host with the
command-line tools installed. The game build alone produces the game.
Run this inline C23 program or save its source and pass the file to
`z23 lab run`.

```sh
z23 lab run --input='{"source":"int main(void){int y=0,v=6; for(int t=0;t<6;++t){v-=1;y+=v;} return y==15?0:1;}"}'
```

Read the exit code in the receipt. Velocity drops before each move, so
the six displacements are 5, 4, 3, 2, 1 and 0. Expect zero for success.
Move the velocity update after the position update. The sum becomes 21
and the same test should fail.

<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # confined run -->

### Step 3. Run a physics scene

Open the [solver example](../../contexts/commons/packages/zphysics/app/main.c).
Build it with a compiler that accepts `-std=c23` from the repository root.

```sh
p=contexts/commons/packages/zphysics
cc -std=c23 -I"$p/include" "$p/app/main.c" "$p"/src/*.c -lm -o build/bin/physics-demo
./build/bin/physics-demo
```

Look for 1,200 steps, ten bodies, 1,200 raycasts and a digest. Repeat
the run before changing anything. Then try a different restitution in
a local copy and compare the digest. To add replay, record each tick’s
input with [zreplay](../../contexts/commons/packages/zreplay/).

<!-- claim: symbol-present zphysics_step contexts/commons/packages/zphysics/app/main.c # example solver loop -->

### Step 4. Script a turn

Start a fresh session with a fixed seed and pipe in three requests.
Keep each request on one line and wait for the corresponding reply in
an interactive client.

```sh
./build/bin/z23-skycombat --agent-stdio --seed=7 <<'END'
{"v":1,"id":1,"op":"observe"}
{"v":1,"id":2,"op":"step","frames":60,"input":{"move_x":0.5},"capture":true}
{"v":1,"id":3,"op":"close"}
END
```

Read one JSON reply per request on standard output. The second request
applies horizontal input for one simulated second and requests an image.
Repeat with `-0.5` and compare the two frames. If a reply goes missing,
observe with a higher ID before sending another step.

See the [session protocol](GAME.md#agent-stdio-session) for frame limits,
capture encoding and recovery after errors.

### Step 5. Package and share

Start with the local guides.

```sh
z23 zcode guide
z23 zcode package guide
```

1. Follow the [node preflight](C23_COMMONS_QUICKSTART.md#one-time-node-preflight).
2. Use the [author steps](C23_COMMONS_QUICKSTART.md#author) to prepare,
   seal and inspect a release plan before publishing.
3. Send the exact package root to a consenting peer. Follow the
   [consumer steps](C23_COMMONS_QUICKSTART.md#consumer) to fetch it and
   the [reproduction steps](C23_COMMONS_QUICKSTART.md#reproducer) to
   compare an independent build.

<!-- claim: symbol-present zcode.package.guide engine/composition/commands/zcode.def # package guide -->

## Developer FAQ

**Can two players join the showcase?** On `main`, the showcase runs
single-player with computer pilots and scripted `--agent-stdio` / `--qa-frames`
runs. Two-player peer-to-peer Sky Combat over a paired Z23 node bridge
(`boot_mesh_game`, `gamelink`, `znetplay`) is under active integration; a
tested two-player quickstart will be added here once the end-to-end node bridge
and direct-peer lanes land on `main`. See the
[playable scope](GAME.md#playable-scope-and-incomplete-integration) and
[gamelink status](../node/GAMELINK.md#implemented-components-vs-node-integration).

**Is the binary fully static?** The build recipe has three desktop paths.
One links a static compiler runtime, another links system frameworks,
and another loads display libraries at runtime. Check the
[recipe](../../apps/skycombat/skycombat.mk) for your target.

**Do I owe royalties?** The [project license](../../LICENSE) grants
royalty-free rights to the covered code. Check the [renderer terms](GAME.md#licences)
and the licenses for any art, music and other dependencies you distribute.

**Where do I go next?** Read the [game guide](GAME.md) for controls and
tests, the [Best 20 packages catalog](BEST_20_GAME_PACKAGES.md) for standalone
C23 libraries, the [trust, privacy and evidence FAQ](GAME_TRUST_AND_EVIDENCE.md)
for offline behavior and verified benchmarks, the [app guide](PLUGIN_APPS.md)
for installation, and the [defensive coding guide](../DEFENSIVE_CODING.md)
before integrating a package.
