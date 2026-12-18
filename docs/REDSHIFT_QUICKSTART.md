<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# First Five Minutes with Z23 Live (Project Redshift)

**Z23 Live (Project Redshift)** is a self-contained ISO C23 + OpenGL 3.3 Core 3D flight sandbox where you can watch, play, and reshape shaders, gameplay rules, and assets **while flying — without restarting the process or resetting the world**.

No command prompt, no blockchain node sync, no wallet, no account, and no compiler are required to launch or start creating visually.

---

## 1. 10-Second Launch

Double-click `z23-redshift.exe` from the preview folder (or launch `./build/bin/z23-openworld --redshift-live` from a source checkout).

Pick any of the four modes from the title overlay (press **`Esc`** at any time to switch modes):

| Mode | What happens |
| :--- | :--- |
| **WATCH** | Live AI-vs-AI aerial pursuit over the Alpine valley and viaduct at 1080p60 with continuous 48 kHz procedural engine, wind, and prop audio. |
| **PLAY** | Instant manual control plus the 90-second **`VIADUCT PURSUIT`** mission — race the AI rival through golden checkpoint rings and press **`[X]`** mid-flight to swap live between the **Redshift** and **Kestrel** aircraft. |
| **CREATE** | Opens straight into live authoring with the Live Creator Studio (`[F2]`), live GLSL shaders, live C23 gameplay hot-reload, the `[F4]` AI creation assistant, and `[F6]` live asset hot-replacement. |
| **LEARN** | Guided interactive walkthrough demonstrating visual, gameplay, and asset hot-reload in the running engine. |

---

## 2. Your First Live Edit in 30 Seconds (No Compiler Needed)

You do not need Clang, GCC, or any toolchain installed to edit the look of the world live:

1. **In-game Live Creator Studio (`[F2]`):**
   Press **`[F2]`** while flying or watching AI-vs-AI to adjust lighting, atmosphere, clouds, trails, and aircraft styling interactively in real time.
2. **Persistent GLSL Shader & PBR Material Hook (`examples/live/world_look.glsl`):**
   Open `examples/live/world_look.glsl` (or `apps/skycombat/examples/live/world_look.glsl` in a source checkout) in any text editor.
   Uncomment the **Golden Sunset** block inside `rs_live_look_sky(...)` or the **Royal Blue Metallic Aircraft** block inside `rs_live_look_material(...)`:

   ```glsl
   sunColor            = vec3(1.38, 0.72, 0.34);
   skyZenith           = vec3(0.06, 0.12, 0.36);
   skyHorizon          = vec3(1.10, 0.56, 0.28);
   cloudDensity        = 1.15;
   cloudShadowStrength = 0.48;
   ```

   Save the file. Redshift detects the change, recompiles the GLSL 330 core sky and PBR shaders on the main OpenGL thread, and swaps them live with zero restart. If you introduce a GLSL syntax error, the HUD displays a `GLSL ERROR` banner with the line number while keeping the last working shader active.

---

## 3. Full Live C23 Gameplay Editing (Under 5 Minutes)

To edit compiled native C23 gameplay logic mid-flight:

1. **Install a local C23 compiler (Windows one-liner):**
   ```powershell
   winget install LLVM.LLVM
   ```
   On Linux or MSYS2, any C23-capable `clang` or `gcc 14+` on `PATH` is detected automatically.
2. **Edit `examples/live/flight_rules.c`:**
   Open `examples/live/flight_rules.c` (which includes the versioned `RS_LIVE_RULES_ABI_V1` header `include/sky_combat/rs_live_rules.h` and `include/game_module_abi.h`). Try changing wingtip trail color, bullseye double-point thresholds, sun warmth, handling scales, or rival AI speed/agility:

   ```c
   /* Crimson high-visibility wingtip trails */
   rs_live_set_rgb(out->trail_rgb, 1.00f, 0.25f, 0.15f);
   out->trail_intensity = 1.60f;

   /* Faster, sharper rival pursuit */
   out->rival_speed_scale = 1.15f;
   out->rival_agility_scale = 1.20f;
   ```

   Save the file. Redshift compiles the C23 module in the background, verifies its SHA3-256 manifest binding, and atomically swaps `rs_live_flight_rules` in-flight — your aircraft stays in the air and your score, combo, and timers keep running.
3. **Safe Compile-Error Recovery & One-Action Undo (`[U]`):**
   Try introducing a deliberate syntax error in `examples/live/flight_rules.c` and saving. The overlay displays `COMPILE ERROR flight_rules.c:<line>` in red while the **last valid C23 generation keeps running uninterrupted**. Fix the error and save again, or press **`[U]`** at any time to immediately roll back to the previous valid generation.

---

## 4. AI-Assisted Live Creation

You can pair Redshift with an AI assistant without leaving the flight or giving up safety boundaries:

- **In-Game AI Creation Assistant (`[F4]`):**
  Press **`[F4]`** to apply a coordinated multi-file C23 (`examples/live/flight_rules.c`) + GLSL (`examples/live/world_look.glsl`) showcase edit mid-flight (or send custom prompts via `<live_dir>/ai_command.json`). Every applied change records a local backup and remains reversible via **`[Z]`** (Studio/AI undo) or **`[U]`** (C23 source undo).
- **Z23 Typed Hot-Compiler Tools (`dev.hotcc.*`) & Local MCP:**
  Connect Claude Code, Codex, or any MCP client to `z23 mcp serve` (see [Local MCP Adapter](agent/AGENT_API.md#local-mcp-adapter) and [Live Hot Compiler](dev/LIVE_HOT_COMPILER.md)), or call the bounded native commands directly:
  - `dev.hotcc.inspect` — Read allowlisted live source (`examples/live/flight_rules.c`) with byte count, line count, SHA3-256 digest, and last-valid backup digest.
  - `dev.hotcc.submit` — Atomically write a bounded source edit (with optional `expected_sha3` optimistic concurrency guard and automatic `.last-valid.c` backup).
  - `dev.hotcc.observe` — Inspect the active published live generation pointer and JSON status telemetry.
  - `dev.hotcc.revert` — Restore the last-valid source backup or repoint a live module to a prior generation.

All edits stay scoped to the allowlisted local live workspace with explicit SHA3-256 verification and single-action rollback.

---

## 5. Live Asset Hot-Replacement

Swap 3D meshes, textures, PBR parameters, and sound effects while the engine is running by placing override files under `examples/live/assets/` (next to `z23-redshift.exe` or in your working directory) and pressing **`[F6]`**:

| Override path | Purpose |
| :--- | :--- |
| `examples/live/assets/hero_aircraft.glb` | Replacement `glTF 2.0` binary (`.glb`) hero aircraft mesh |
| `examples/live/assets/hero_livery.png` | Replacement PNG fuselage/wing livery texture |
| `examples/live/assets/hero_material.cfg` | Replacement PBR material parameters (albedo, metallic, roughness) |
| `examples/live/assets/ring_sfx.wav` | Replacement WAV checkpoint-ring sound effect |

Malformed or unreadable files are rejected safely, keeping the active verified Apache-2.0 assets loaded.

---

## 6. Controls Reference

| Input | Action |
| :--- | :--- |
| **`W` / `A` / `S` / `D`** or **Arrow Keys** / **Mouse** | Pitch and roll flight controls |
| **`Left Shift`** / **`Right Shift`** / **`Space`** | Boost / afterburner |
| **`Tab`** | Toggle autopilot (`WATCH` AI pilot vs. manual flight) |
| **`X`** | Swap aircraft mid-flight (**Redshift** ↔ **Kestrel**) |
| **`C`** (or gamepad North button) | Cycle camera view |
| **`B`** | Start the **Bridge Arch Challenge** |
| **`E`** (or gamepad West button) | Toggle easy flight assist |
| **`R`** | Reset flight / instant-retry **`VIADUCT PURSUIT`** |
| **`M`** | Toggle mouse steering |
| **`F2`** | Toggle **Live Creator Studio** |
| **`F3`** | Toggle **LIVE C23** developer telemetry overlay |
| **`F4`** | Apply in-game **AI live creation** edit (`[Z]` to undo) |
| **`F6`** | Cycle / hot-reload hero aircraft assets (`examples/live/assets/`) |
| **`Z`** | **One-action undo** for Studio & AI live edits |
| **`U`** | **One-action undo** to previous valid live C23 generation |
| **`Esc`** (or gamepad Start) | Toggle mode menu (`WATCH` / `PLAY` / `CREATE` / `LEARN`) |

---

## 7. Supported Hardware & Verified Performance

- **Verified reference benchmark (NVIDIA GeForce RTX 2080 SUPER, Windows x86-64):**
  - Resolution & cadence: **`1080p60`** (`1920x1080 @ 60 FPS`)
  - GPU frame time: **`p95 = 5.81 ms`**
  - Audio: Continuous **48 kHz real-time procedural synthesis**
  - Live reload: C23 gameplay + GLSL look hot-swap with zero process restart or world reset
- **Supported hardware:**
  - Windows 10 / 11 (x86-64) or Linux (x86-64)
  - OpenGL 3.3 Core capable GPU with current vendor drivers
  - 4 GB+ system RAM and standard audio output
  - Optional: LLVM/Clang (`winget install LLVM.LLVM`) or GCC 14+ for live C23 compilation

---

## 8. Build From Source & Reproducible Preview Packaging

Requires a C23 compiler (`gcc 14+` or `clang`), GNU `make`, and OpenGL 3.3 drivers (see [Windows setup](node/WINDOWS.md) or [Game Engine hub](commons/GAME_ENGINE.md)).

### Build and run from source

```sh
make -f apps/skycombat/skycombat.mk -j openworld
./build/bin/z23-openworld --redshift-live
```

### Build the reproducible Windows preview bundle

The `windows-preview` target packages a self-contained directory at `build/preview/z23-live-windows/` containing `z23-redshift.exe`, live editable C23/GLSL templates, ABI headers, licenses/notices, this quickstart, the 3 verified Apache-2.0 aircraft assets, and a deterministic `SHA256SUMS.txt`:

```sh
make -f apps/skycombat/skycombat.mk windows-preview \
  Z23_AIRCRAFT_ASSETS_DIR=/path/to/verified-aircraft-assets
```

If `./assets/manifests/redshift-kit.json` already exists in the checkout root, `Z23_AIRCRAFT_ASSETS_DIR` may be omitted. The packager intentionally refuses to read `~/.z23/assets` so unverified local scenery or private pilot models can never leak into a public preview bundle. <!-- doc-path-ok: staged preview asset vault manifest -->

Verify a staged preview bundle at any time:

```sh
cd build/preview/z23-live-windows && sha256sum -c SHA256SUMS.txt
```

---

## 9. Asset Provenance & Licensing

- **100% Apache-2.0 project code and aircraft models:** `Redshift.glb`, `Kestrel.glb`, and `Propeller.glb` are reproduced byte-identically from the Apache-2.0 C23 generator and pinned by SHA3-256 in [`docs/ATTRIBUTIONS.md`](ATTRIBUTIONS.md) and [`NOTICE`](../NOTICE).
- **100% Apache-2.0 procedural world and pilot geometry:** Public builds render built-in procedural terrain, Alpine viaduct, forests, checkpoint rings, and pilot geometry; no non-public scenery GLBs or private pilot models are included.
- **Permissive third-party notices:** Vendored components (`raylib` zlib/libpng, `Inter` SIL OFL 1.1, `stb_truetype` MIT/Public Domain) retain their original licenses, shipped alongside [`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE) in every preview bundle.

---

## 10. Honest Security & Known Limitations

- **Trusted local C23 projects only:** Live C23 hot-reload compiles and loads native shared modules directly into the running process. Treat `examples/live/flight_rules.c` as native code and never open or compile untrusted `.c` files.
- **Unsigned preview executable:** Prebuilt `z23-redshift.exe` preview binaries are currently unsigned. Windows SmartScreen may display an "Unknown publisher" notice on first launch; verify `SHA256SUMS.txt` or compile from source.
- **Compiler required only for C23 edits:** Without LLVM/Clang or GCC on `PATH`, `WATCH`, `PLAY`, `LEARN`, `[F2]` Live Creator Studio, `examples/live/world_look.glsl`, and `[F6]` asset hot-replacement all work immediately; `examples/live/flight_rules.c` hot-compilation activates as soon as a compiler is installed.
- **Single-player preview scope:** Redshift currently focuses on local single-player flight, AI-vs-AI pursuit, and live authoring. Networked multiplayer is not yet wired into Redshift.

Back to the [Z23 README](../README.md).
