<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# apps/skycombat: where to change what

The game is one program. `main()` in `src/sky_combat_multiplayer_ultimate.c` is the
entry point and holds most visible tuning. Search for the symbols below; line
numbers move.

## Visible changes

- Player aircraft colour: in `main()`, the first call
  `aircraft_manager_add_with_team(game.aircraft_mgr, "PLAYER 1", RED, ...)`.
  Change its `Color` argument (any raylib colour such as `GREEN`). The other four
  calls right after it colour the AI aircraft. `render_aircraft_ultimate()` draws
  the plane from the `color` field of `managed_aircraft_t`.
- Speed, boost, throttle: `apply_boost_and_throttle()`. Boost sets
  `boost_timer = 0.75f` and `speed = AIRCRAFT_MAX_SPEED * 2.5f`; held throttle adds
  `60.0f * dt` up to `AIRCRAFT_MAX_SPEED * 1.2f`; coasting subtracts `25.0f * dt`
  down to `AIRCRAFT_MIN_SPEED`. The base limits `AIRCRAFT_MAX_SPEED` and
  `AIRCRAFT_MIN_SPEED` are `#define`s in `include/sky_combat/models/aircraft.h`.
- HUD: `render_hud_ultimate()` draws the timer, team score bars and status;
  `render_game_hud()` wraps it. The data-only HUD part (`--hud-part`, see
  `part/expr_format.md`) is fed by `update_part_hud()`, which fills the
  `XF_*` fields (`XF_BOOST_MS`, `XF_SHIELD`, ...) declared in `part/expr_format.h`.
- Enemy count and difficulty: the `aircraft_manager_add_with_team()` calls in
  `main()` are the roster (four AI entries marked as AI; add or remove calls, up
  to the manager's capacity). Difficulty is the `ai_skill` loop right below them
  (`0.6f + (float)(rand() % 40) / 100.0f`); the AI logic is `apps/skycombat/src/systems/ai_system.c`.
- Match rules: `game.match->rules.score_limit`, `time_limit`, `respawn_time`,
  `team_count` in `main()`.

## Build and preview

- Build: `make game` links `build/bin/z23-skycombat` and needs X11/GL; it does not run
  the game. `make game-check` compiles everything and links nothing (headless safe).
- Preview: run `build/bin/z23-skycombat` for a window, or
  `build/bin/z23-skycombat --qa-frames=N` to render N frames (1 to 3600,
  `SKY_COMBAT_QA_FRAMES_MAX`) and exit.
  Add `--capture=PATH` (needs `--qa-frames`) to also save the last frame as a PNG at PATH.
  On a host with no display (ssh, a server, a CI box), prefix either command with
  `xvfb-run -a`, for example `xvfb-run -a build/bin/z23-skycombat --qa-frames=120`.
  Wrap the command from the `Preview:` line that the app build step prints the same way:
  `xvfb-run -a <that command>`.
  QA and agent sessions use the 960×540 agent viewport; interactive mode keeps the full-resolution window.
  `build/bin/z23-skycombat --version` prints `z23-skycombat v1 (source <12 hex>)` and
  `source-id <64 hex>` (the node's build source identity, `unknown` outside the root build),
  exits 0 and opens no window. A `--qa-frames=N` run steps a fixed 1/60 s, drives the explicit tick clock (`sky_game_runtime_time()` is frame/60, never the wall clock, so AI trajectories do not depend on loader time or pacing), seeds libc and raylib RNG with seed 1 (override with `--seed=UINT32`) so two runs do identical work, and on exit prints
  one line: `QA_FRAME_TIMES frames=N first_frame_us=U min_us=.. median_us=.. p95_us=.. p99_us=..
  max_us=.. state_digest=<16 hex>` (`state_digest` hashes every aircraft pose, health, kills, deaths and the team scores at the last frame: two runs with the same seed and N print the same one; monotonic clock around each frame, nearest-rank percentiles; `first_frame_us` is
  main entry to the first presented frame, excluding loader time; frames are paced by
  `SetTargetFPS`, so they measure present-to-present time, not CPU cost).

## OpenWorld drop-in features

New OpenWorld features must NOT edit `apps/skycombat/skycombat.mk` directly.
Instead, drop a self-contained fragment at
`apps/skycombat/features.d/<feature>.mk` that appends (`+=`) to the five
OpenWorld hook variables (`OPENWORLD_FEATURE_CPPFLAGS`,
`OPENWORLD_FEATURE_SRCS`, `OPENWORLD_FEATURE_HEADERS`,
`OPENWORLD_FEATURE_TESTS`, `OPENWORLD_FEATURE_LDFLAGS`).
`apps/skycombat/skycombat.mk` includes
`$(sort $(wildcard $(SKYCOMBAT_DIR)/features.d/*.mk))` automatically, wires
sources into `z23-openworld` without colliding with `SKYCOMBAT_SUPPORT_OBJS`,
excludes `OPENWORLD_FEATURE_HEADERS` from `SKYCOMBAT_GAME_HEADERS` so
`make print-game-closure` and `z23-skycombat` stay untouched, and aggregates
feature tests under `make -f apps/skycombat/skycombat.mk openworld-feature-tests`.
See [`apps/skycombat/features.d/README.md`](features.d/README.md) for the full contract and
boundary rules (zero `core/` or `engine/` includes or links).

## Tests

Focused groups: `test_skycombat_models`, `test_skycombat_expr`, `test_skycombat_input`,
`test_skycombat_parts`, `test_skycombat_macho_parts`, `test_skycombat_qa_frames`,
`test_skycombat_fp_contract`, `test_skycombat_node_telemetry`. Run one with
`make t ONLY=test_skycombat_models`.
Colour and tuning edits are not covered by a unit test: confirm them with a
`--qa-frames` run. With `--capture=PATH` the frame is a fixed-step third-person
view with your aircraft at the centre, and the run also prints
`Sky Combat: player colour R,G,B at x,y` (the pixels sampled at the aircraft,
x,y in the PNG). A `RED` aircraft prints red-dominant values, `GREEN` green-dominant.
