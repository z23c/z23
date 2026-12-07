<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Volunteer autopilot

Leave one machine you control to take volunteer jobs, check them locally,
and publish a bundle only after that check passes. You pin the maintainer
keys you trust. The machine does not accept work from anyone else.

The wider contribution rules are in [Contributing](../../.github/CONTRIBUTING.md).
Probe the host, write a private policy, then leave `z23 contrib autopilot`
running. `z23 contrib me` is the live scorecard. `z23 contrib pause` is the
kill switch. The public browser board is `GET /contrib`; the public
dashboard is `https://z23.sh/contrib`.

## Quickstart

1. Probe this host. `fleet.contrib.probe` reports the OS, logical CPU count,
   RAM, free disk, `git`, `make`, and a C compiler when `cc`, `gcc`, or
   `clang` resolves. It looks up seven drivers on `PATH`: `codex`, `claude`,
   `grok`, `opencode`, `agy`, `ollama`, and `custom`. Omit `versions` and
   the probe spawns nothing. Login presence is a stat or a non-empty auth
   variable, and the probe never opens a credential file. Codex checks
   `~/.codex/auth.json`. Claude checks `~/.claude.json`. Grok checks
   `~/.grok`. OpenCode checks `~/.config/opencode`. Antigravity (`agy`)
   checks `~/.gemini`. Ollama is ready when its local binary resolved.
   `zcl_contrib_recommend_mode` recommends offload
   when logical cores are under 8, available RAM is under 8192 MiB, or no
   compiler resolves. The policy words for that choice are
   `patch-only-offload` and `full-local`.

   ```sh
   z23 contrib probe
   ```

<!-- claim: symbol-present fleet.contrib.probe engine/composition/commands/fleet.def # host probe command -->
<!-- claim: symbol-present zcl_contrib_recommend_mode tools/command/native_contrib_probe.h # offload under 8 cores or 8192 MiB -->
<!-- claim: symbol-present zcl_contrib_driver_id_at tools/command/native_contrib_driver.c # seven driver ids -->
<!-- claim: symbol-present zcl_contrib_probe_auth_present tools/command/native_contrib_probe_auth.c # stat-only login presence -->
<!-- claim: symbol-present .codex/auth.json tools/command/native_contrib_probe_auth.c # codex login file -->
<!-- claim: symbol-present .claude.json tools/command/native_contrib_probe_auth.c # claude login file -->
<!-- claim: symbol-present .grok tools/command/native_contrib_probe_auth.c # grok login directory -->
<!-- claim: symbol-present .config/opencode tools/command/native_contrib_probe_auth.c # opencode login directory -->
<!-- claim: symbol-present .gemini tools/command/native_contrib_probe_auth.c # agy login directory -->

2. Sign the Apache-2.0 and Developer Certificate of Origin grant once:

   ```sh
   z23 fleet contrib agree --accept_apache_2_0=true
   ```

   `ZCL_CONTRIB_ACCEPT_APACHE_2_0=1` is the same acceptance. The command is
   `fleet.contrib.agree`.

3. Write a private mode `0600` worker policy. `<you>` is your handle.
   `<64-hex>` is the maintainer key, 64 lowercase hex characters. `areas`
   is a comma list of the eight area names (`docs-claims` is one of them).
   Omitting `areas` allows `crypto-tests`, `codecs-parsers`, and
   `docs-claims`. Omitting `mode` and `driver` selects `auto`. Both call
   `zcl_contrib_probe_host`, which spawns nothing. Mode follows the probe
   recommendation above. Driver is the first installed driver with
   `auth_ready` login presence, otherwise the first installed driver,
   otherwise `codex`. The init allowlist also accepts `sol`. The host probe
   does not look `sol` up. Pass `force` only when replacing an existing
   policy. When `out` is omitted, the path is
   `$HOME/.config/z23/contrib-worker.json`. The reply field `next_steps`
   names one `z23 contrib next --config=<policy>` line. Pass
   `--from_node=true` to stamp that flag into the scheduler templates
   below, so a local node replaces `board.json`. Pass an absolute
   `--launchd_plist_out` for a macOS LaunchAgent, or an absolute
   `--windows_task_xml_out` for a Windows Task Scheduler task.

   ```sh
   z23 contrib init --handle=<you> --pinned_maintainer=<64-hex>
   ```

   That command is `fleet.contrib.init`. It writes the policy through the
   owner-only file helper.

<!-- claim: symbol-present fleet.contrib.init engine/composition/commands/fleet.def # private worker policy -->
<!-- claim: symbol-present zcl_contrib_probe_host tools/command/native_contrib_probe.h # zero-subprocess host probe -->
<!-- claim: symbol-present crypto-tests,codecs-parsers,docs-claims tools/command/native_contrib_init_spec.c # default init areas -->
<!-- claim: symbol-present platform_private_file_publish_no_clobber tools/command/native_contrib_init_io.c # owner-only policy write -->
<!-- claim: symbol-present from_node tools/command/native_contrib_init_spec.c # init stamps from_node into templates -->
<!-- claim: symbol-present launchd_plist_out tools/command/native_contrib_init_spec.c # optional LaunchAgent path -->
<!-- claim: symbol-present windows_task_xml_out tools/command/native_contrib_init_spec.c # optional Windows task XML -->

4. Dry-run one autopilot tick, then leave it running. `fleet.contrib.autopilot`
   reads the policy and a board file: an offline snapshot or a live
   `fleet.board.list` envelope. Pass `from_node=true` to read the local
   node's public contrib room through `fleet.board.list` instead of
   `board_file`. That flag refuses an explicit `board_file` and does not
   open `<state_dir>/board.json`. Omit `config`, `board_file`,
   `repo_root`, and `claimant_pubkey` and the tick uses fail-closed
   defaults: `$HOME/.config/z23/contrib-worker.json`, `<state_dir>/board.json`,
   `.`, and `Z23_CONTRIB_PUBKEY` (64 lowercase hex). An omitted `state_dir`
   is `$XDG_STATE_HOME/z23/contrib` when that variable is set, otherwise
   `$HOME/.local/state/z23/contrib`. A missing home, a bad path, or a pubkey
   that is not 64 lowercase hex refuses the tick. Passing a flag replaces
   that one default. `--dry_run=true` records local status. It does not
   start the driver and it does not write a bundle. Omit `--dry_run` for a
   live tick.

   ```sh
   z23 contrib autopilot --dry_run=true
   z23 contrib autopilot
   ```

   `fleet.contrib.init` writes an optional user unit when
   `systemd_unit_out` is an absolute path, and a matching user timer when
   `systemd_timer_out` is an absolute path. The unit sets `Nice=15`,
   `IOSchedulingClass=idle`, and `MemoryMax=4G`.
   `EnvironmentFile=-%h/.config/z23/contrib-env` is optional. Put
   `Z23_CONTRIB_PUBKEY=<64-hex>` in that file, mode `0600`. The timer
   fires the unit every 5 minutes: `OnBootSec=2m`, `OnUnitActiveSec=5m`,
   `RandomizedDelaySec=60s`, and `Persistent=true`. Its `Unit=` name is
   the written unit's basename when that ends in `.service`, otherwise
   the standard `z23-contrib-autopilot.service`, so a timer without a
   unit still arms the default service. The reply names
   `systemd_unit_path` and `systemd_timer_path`, and `next_steps`
   carries the enable line. Arm the standard pair in
   `~/.config/systemd/user/` with one paste:

   ```sh
   systemctl --user daemon-reload && systemctl --user enable --now z23-contrib-autopilot.timer
   ```

   On macOS, `launchd_plist_out` writes a LaunchAgent whose label is
   `com.z23.contrib.autopilot`. It runs at load and every 300 seconds
   at `Nice` 15. Load it with `launchctl load -w <plist>`.

   ```sh
   z23 contrib init --handle=<you> --pinned_maintainer=<64-hex> --launchd_plist_out="$HOME/Library/LaunchAgents/com.z23.contrib.autopilot.plist"
   launchctl load -w "$HOME/Library/LaunchAgents/com.z23.contrib.autopilot.plist"
   ```

   On Windows, `windows_task_xml_out` writes a Task Scheduler task that
   runs `z23.exe contrib autopilot` every 5 minutes after logon
   (`PT5M`) and does not start on battery. Register it with one line:

   ```sh
   z23 contrib init --handle=<you> --pinned_maintainer=<64-hex> --windows_task_xml_out=C:/z23/z23-contrib-autopilot.xml
   schtasks /Create /TN Z23ContribAutopilot /XML C:/z23/z23-contrib-autopilot.xml
   ```

   Add `--from_node=true` to init when a local node is running. The
   unit, plist, and task then pass `--from_node=true`, and the tick
   does not open `board.json`.

   The board file is the offline snapshot or a live envelope. A live
   board is the JSON reply of `fleet.board.list`: schema `zcl.result.v1`
   with `data_schema` `zcl.fleet_board_list.v1`. A `note`, any other
   non-contrib kind, or human prose in `text` is skipped; a text string
   that parses as a JSON object is the post body. Malformed fields,
   `ok` false, and an offline board with `now <= 0` fail closed. A live
   board with no clock leaves time to the command: `z23 contrib next`
   uses the wall clock, and the autopilot keeps its command clock. With
   `XDG_STATE_HOME` unset, refresh the default board file from a
   running node:

   ```sh
   z23 fleet board list --scope=public --room=contrib > "$HOME/.local/state/z23/contrib/board.json"
   ```

   In auto mode the tick keeps the preferred ready driver while it is
   healthy. A newest `local_fail` younger than 1800 seconds cools that
   driver and the next ready healthy driver runs the card. When every
   ready driver is cooling, the oldest `local_fail` wins and the
   preferred id breaks the tie. A pinned `--driver` is never replaced. A
   missing telemetry spool counts as zero events; an unreadable spool
   fails the tick.

   Quota, rate-limit, and HTTP 429 failures extend that cooldown. One
   such failure still cools the driver for 30 minutes (1800 seconds).
   Two consecutive quota-class failures cool it for 2 hours (7200
   seconds). Three or more cool it for 6 hours (21600 seconds). Any
   other `local_fail` or `driver_fail` stays at 1800 seconds. When the
   winning card has difficulty `S`, `M`, or `L`, auto mode ranks ready
   drivers by tier fit plus recent efficiency. `ollama`, `opencode`,
   and `grok` score highest on `S`. `codex` and `agy` score highest on
   `M`. `claude` and `custom` score highest on `L`. A pinned
   `--driver` is never replaced.

   Before a claim, an armed host yield guard samples the machine in
   under 2 ms. It yields the tick during `quiet_hours_local`, on
   battery, or above `max_host_load_pct`. A non-empty
   `quiet_hours_local` (`HH:MM-HH:MM`, local time, start different
   from end, overnight wrap allowed) or a `max_host_load_pct` from 1
   to 100 arms the guard. A fresh policy writes an empty window and
   `max_host_load_pct` 0, so the guard stays off until you set one of
   those. `allow_on_battery` false yields on battery only while the
   guard is armed; an unknown battery reading does not block. When
   the guard is armed and the policy wants local verify, available
   RAM under 2048 MiB or free disk under 4 GiB downgrades that tick
   to `PATCH_ONLY_OFFLOAD` instead of yielding.

<!-- claim: symbol-present fleet.contrib.autopilot engine/composition/commands/fleet.def # pinned worker tick -->
<!-- claim: symbol-present dry_run tools/command/native_contrib_autopilot_cmd.c # boolean dry-run flag -->
<!-- claim: symbol-present apc_default_config tools/command/native_contrib_autopilot_load.c # default worker policy path -->
<!-- claim: symbol-present apc_default_board tools/command/native_contrib_autopilot_load.c # default board.json under state_dir -->
<!-- claim: symbol-present apc_default_state tools/command/native_contrib_autopilot_load.c # XDG or home state directory -->
<!-- claim: symbol-present apc_env_pubkey tools/command/native_contrib_autopilot_load.c # claimant from Z23_CONTRIB_PUBKEY -->
<!-- claim: symbol-present BAD_KEY tools/command/native_contrib_autopilot_cmd.c # refuse a missing or non-hex pubkey -->
<!-- claim: symbol-present Nice=15 tools/command/native_contrib_init_spec.c # polite user-unit priority -->
<!-- claim: symbol-present IOSchedulingClass=idle tools/command/native_contrib_init_spec.c # idle IO class -->
<!-- claim: symbol-present MemoryMax=4G tools/command/native_contrib_init_spec.c # four gigabyte cap -->
<!-- claim: symbol-present EnvironmentFile=-%%h/.config/z23/contrib-env tools/command/native_contrib_init_spec.c # optional pubkey file -->
<!-- claim: symbol-present systemd_timer_out tools/command/native_contrib_init_spec.c # optional timer output path -->
<!-- claim: symbol-present systemd_timer_path tools/command/native_contrib_init.c # timer path in the reply -->
<!-- claim: symbol-present OnBootSec=2m tools/command/native_contrib_init.c # first tick two minutes after boot -->
<!-- claim: symbol-present OnUnitActiveSec=5m tools/command/native_contrib_init.c # five minute tick interval -->
<!-- claim: symbol-present RandomizedDelaySec=60s tools/command/native_contrib_init.c # timer jitter -->
<!-- claim: symbol-present Persistent=true tools/command/native_contrib_init.c # catch up missed ticks -->
<!-- claim: symbol-present z23-contrib-autopilot.service tools/command/native_contrib_init.c # default timer service -->
<!-- claim: symbol-present daemon-reload tools/command/native_contrib_init.c # timer enable next step -->
<!-- claim: symbol-present zcl_contrib_next_is_live tools/command/native_contrib_next_live.c # live board envelope detection -->
<!-- claim: symbol-present zcl.fleet_board_list.v1 tools/command/native_contrib_next_live.c # live board data schema -->
<!-- claim: symbol-present ap_pick_driver_from_probe tools/command/native_contrib_autopilot_pick.c # auto driver pick with cooldown -->
<!-- claim: symbol-present AP_DRIVER_FAILOVER_COOLDOWN_S tools/command/native_contrib_autopilot_priv.h # thirty minute driver cooldown -->
<!-- claim: symbol-present ap_driver_cooldown_s tools/command/native_contrib_autopilot_priv.h # quota streak cooldown -->
<!-- claim: symbol-present 7200 tools/command/native_contrib_autopilot_tier.c # two-hour quota cooldown -->
<!-- claim: symbol-present 21600 tools/command/native_contrib_autopilot_tier.c # six-hour quota cooldown -->
<!-- claim: symbol-present ap_driver_score_for_card tools/command/native_contrib_autopilot_tier.c # S M L driver tier fit -->
<!-- claim: symbol-present zcl_contrib_host_guard_sample tools/command/native_contrib_host_guard.h # host sample under 2 ms -->
<!-- claim: symbol-present quiet_hours_local tools/command/native_contrib_host_guard.h # local yield window -->
<!-- claim: symbol-present allow_on_battery tools/command/native_contrib_host_guard.h # battery yield flag -->
<!-- claim: symbol-present max_host_load_pct tools/command/native_contrib_host_guard.h # host load cap -->
<!-- claim: symbol-present downgrade_patch_only_offload tools/command/native_contrib_host_guard.c # low RAM or disk downgrade -->
<!-- claim: symbol-present launchctl tools/command/native_contrib_init.c # load the LaunchAgent -->
<!-- claim: symbol-present com.z23.contrib.autopilot tools/command/native_contrib_init_plist.c # LaunchAgent label -->
<!-- claim: symbol-present PT5M tools/command/native_contrib_init_wintask.c # five minute task interval -->
<!-- claim: symbol-present Z23ContribAutopilot tools/command/native_contrib_init.c # schtasks task name -->
<!-- claim: symbol-present --from_node=true tools/command/native_contrib_init.c # generated autopilot reads the node -->

Check the machine, the scorecard, and the kill switch any time:

```sh
z23 contrib me
z23 contrib stats
z23 contrib pause
z23 contrib pause --immediate=true
z23 contrib resume
z23 contrib next --config=<policy> --board_file=<board.json>
z23 contrib card
z23 contrib card --format=markdown
```

`z23 contrib next` ranks eligible jobs with a 7-day deficit
round-robin. Counts use the trailing 7 days (`7 * 86400` seconds).
`area_weights` sets each area's target share (`weight_bps` from 1 to
10000). An empty weight list splits that target equally across areas
that still have an eligible job. `denied_areas` drops those areas
before ranking. SHA3-256 of the worker key and the card id adds a
small anti-herd jitter so one card is not taken by every volunteer.
The reply adds `selection_reason` and a `routing` object with
`target_bps`, `actual_bps`, `deficit_bps`, and drop counts.

`fleet.contrib.me` reads local telemetry, the pause sentinel, and optional
verdicts, and writes nothing, including when the state directory is absent.
`fleet.contrib.stats` reads one local verdicts file, counts each landed
commit once, and writes nothing. `fleet.contrib.pause` writes the pause
sentinel. The default drains the current card and starts nothing new.
`--immediate=true` stops at once. `fleet.contrib.resume` removes the
sentinel when it is a regular file. An absent sentinel is already resumed.
`fleet.contrib.next` needs the policy file and a board file and formats one
verified brief.

`fleet.contrib.me` also reads the autopilot `status.json` under the state
directory and shows its driver, mode, active card, and state. The 24h
counters count every canonical outcome: `landed`, `submitted`,
`driver_fail`, `local_fail`, `net_err`, `rejected`, `yielded`,
`yielded_tie`, `preflight_caught`, and `paused`. A pause sentinel still
wins, and a symlink status file fails closed. On a TTY, `z23 contrib me`
prints `Drivers:` with up to four per-driver run counts.
`fleet.contrib.card` (`z23 contrib card`) prints a shareable ASCII
impact card from local verdicts. `--format=markdown` prints Markdown.
The same 64-hex key is the public profile
`https://z23.sh/explorer/contrib?key=<64-hex>`.

<!-- claim: symbol-present fleet.contrib.me engine/composition/commands/fleet.def # live volunteer scorecard -->
<!-- claim: symbol-present fleet.contrib.stats engine/composition/commands/fleet.def # landed-commit rank -->
<!-- claim: symbol-present fleet.contrib.pause engine/composition/commands/fleet.def # pause sentinel -->
<!-- claim: symbol-present fleet.contrib.resume engine/composition/commands/fleet.def # clear pause sentinel -->
<!-- claim: symbol-present fleet.contrib.next engine/composition/commands/fleet.def # one verified brief -->
<!-- claim: symbol-present status.json tools/command/native_contrib_cli_me_status.c # live autopilot status file -->
<!-- claim: symbol-present zcl_contrib_telemetry_outcome_kind tools/command/native_contrib_telemetry.h # canonical outcome classes -->
<!-- claim: symbol-present yielded_tie tools/command/native_contrib_telemetry_json.c # canonical outcome names -->
<!-- claim: symbol-present ROUTER_WINDOW_S tools/command/native_contrib_area_router.c # seven day deficit window -->
<!-- claim: symbol-present zcl_sha3_256 tools/command/native_contrib_area_router.c # anti-herd dispersion -->
<!-- claim: symbol-present zcl_contrib_router_pick tools/command/native_contrib_area_router.h # deficit round-robin pick -->
<!-- claim: symbol-present area_weights tools/command/native_contrib_policy.c # policy area targets -->
<!-- claim: symbol-present denied_areas tools/command/native_contrib_policy.c # policy areas to skip -->
<!-- claim: symbol-present selection_reason tools/command/native_contrib_next_route.c # why next picked the card -->
<!-- claim: symbol-present zcl_contrib_next_push_route tools/command/native_contrib_next_route.c # routing object on next -->
<!-- claim: symbol-present Drivers: tools/command/cli_render_contrib_ux_extra.c # per-driver line on contrib me -->
<!-- claim: symbol-present fleet.contrib.card engine/composition/commands/fleet.def # shareable impact card -->
<!-- claim: symbol-present markdown tools/command/native_contrib_card_cmd.c # markdown card format -->
<!-- claim: symbol-present /explorer/contrib?key= contexts/explorer/views/src/explorer_contrib_view_js.c # public profile query -->

On a node that serves the agent API, and in the browser at `GET /contrib`
(redirects to `GET /explorer/contrib`):

- `GET /api/v1/contrib/leaderboard` is the public rank list.
- `GET /api/v1/contrib/me?key=<64-hex>` is one contributor. `key` is 64
  lowercase hex characters.
- `GET /api/v1/contrib/jobs` lists open jobs. The live public feed
  is `https://z23.sh/api/v1/contrib/jobs`. The only query keys are
  `area`, `tier_max` (`0`, `1`, or `2`), and `limit` (`1` through `100`).
  The defaults are `tier_max` `2` and `limit` `50`. Any other query is
  HTTP 400.
- `GET /api/v1/events` streams server-sent events. A contribution decision
  is `event: contrib_verdict`.

The explorer page is same-origin HTML with no CDN. API text is assigned
with `textContent`. A local agent-REST node opens `GET /api/v1/events` and
applies `event: contrib_verdict` at once. When that stream never opens,
including on a public HTTPS node that does not serve those events, the
page polls the three reads every 15 seconds.

The page also shows a live `open_jobs` total from the jobs list. It
refreshes on load, on the 15 second poll, and on each `contrib_verdict`
event.

A public-node operator can serve the jobs and verdicts reads from
operator state files instead of the datadir ledgers. Set
`Z23_CONTRIB_JOBS_FILE` or `Z23_CONTRIB_VERDICTS_FILE` to a non-empty
path and that one regular file is read. The open refuses symlinks. An
unset or empty value keeps the datadir, `XDG_STATE_HOME`, and `HOME`
resolution, and the canonical `-datadir` is never touched.

<!-- claim: symbol-present /api/v1/contrib/leaderboard engine/composition/src/boot_agent_rest_contrib_stats.c # public rank list -->
<!-- claim: symbol-present /api/v1/contrib/me engine/composition/src/boot_agent_rest_contrib_stats.c # one contributor -->
<!-- claim: symbol-present /api/v1/contrib/jobs engine/composition/src/boot_agent_rest_contrib_jobs.c # open contribution jobs -->
<!-- claim: symbol-present zcl.contrib_jobs_http.v1 engine/composition/src/boot_agent_rest_contrib_jobs.c # jobs response schema -->
<!-- claim: symbol-present /api/v1/events engine/controllers/src/api_controller_service_catalog.c # server-sent events -->
<!-- claim: symbol-present contrib_verdict engine/composition/src/boot_agent_rest_events.c # contribution decision event -->
<!-- claim: symbol-present /explorer/contrib contexts/explorer/controllers/src/explorer_controller.c # browser board and /contrib redirect -->
<!-- claim: symbol-present textContent contexts/explorer/views/src/explorer_contrib_view_js.c # API strings are not inserted as HTML -->
<!-- claim: symbol-present EventSource contexts/explorer/views/src/explorer_contrib_view_js.c # local agent-REST verdict stream -->
<!-- claim: symbol-present 15000 contexts/explorer/views/src/explorer_contrib_view_js.c # fifteen second poll -->
<!-- claim: symbol-present open_jobs contexts/explorer/views/src/explorer_contrib_view_js.c # live open-jobs KPI -->
<!-- claim: symbol-present total_open contexts/explorer/views/src/explorer_contrib_view_js.c # jobs response open count -->
<!-- claim: symbol-present Z23_CONTRIB_JOBS_FILE engine/controllers/src/api_controller_contrib.c # operator jobs file override -->
<!-- claim: symbol-present Z23_CONTRIB_VERDICTS_FILE engine/controllers/src/api_controller_contrib.c # operator verdicts file override -->
<!-- claim: symbol-present O_NOFOLLOW engine/controllers/src/api_controller_contrib.c # symlink-refusing open -->

## AI tools and machine size

`zcl_contrib_probe_host` looks up seven drivers by name on `PATH`:
`codex`, `claude`, `grok`, `opencode`, `agy`, `ollama`, and `custom`.
A hit must be a regular file and must not be world-writable. `auth_ready`
is login presence only. `zcl_contrib_probe_auth_present` stats a path or
tests that an auth variable is non-empty. It never opens a credential
file and never copies an environment value. Codex stats
`~/.codex/auth.json` (a non-empty file). Claude stats `~/.claude.json`.
Grok stats `~/.grok`. OpenCode stats `~/.config/opencode`. Antigravity
(`agy`) stats `~/.gemini`. Ollama is ready when the local binary resolved.
A set, non-empty auth variable also counts for the other drivers. The
probe stores a short tag in `auth_source` (`openai`, `anthropic`, `xai`,
`opencode`, `gemini`, `ollama`, or `custom`). It does not copy the
variable's value into the result. A separate `--version` probe keeps
printable ASCII and scrubs `sk-`, `xai-`, `AIza`, and `Bearer` tokens
from the captured text before that text is kept.

`zcl_contrib_recommend_mode` picks the compute mode from the live machine:

- `PATCH_ONLY_OFFLOAD` when logical cores are under 8, available RAM is
  under 8192 MiB, or none of `cc`, `gcc`, and `clang` resolves. This
  machine does not need a local C23 build. It can still send a patch
  bundle for a job marked offload-ok.
- `LOCAL_VERIFY` on any other probed machine.

The policy file stores `patch-only-offload` or `full-local`.
The probe JSON uses `PATCH_ONLY_OFFLOAD` and `LOCAL_VERIFY` for those
same choices. `mode=auto` on init follows `zcl_contrib_recommend_mode`
through `zcl_contrib_probe_host`.

<!-- claim: symbol-present zcl_contrib_recommend_mode tools/command/native_contrib_probe.h # offload versus local verify -->
<!-- claim: symbol-present PATCH_ONLY_OFFLOAD tools/command/native_contrib_probe_json.c # probe JSON offload name -->
<!-- claim: symbol-present LOCAL_VERIFY tools/command/native_contrib_probe_json.c # probe JSON local name -->

## Safety, control, and budgets

`zcl_contrib_policy_matches_job` admits a job only when its signer is one
of your pinned maintainer keys, the area is allowed, an offload policy
sees `offload_ok`, the token estimate fits, and every owned path matches
an allow glob and misses the deny globs. Init denies `core/**`,
`engine/reducer/**`, `contexts/wallet/**`, `Makefile`, and `tools/lint/**`.
Job paths also refuse `core/`, `engine/reducer/`, and `contexts/wallet/`.

<!-- claim: symbol-present zcl_contrib_policy_matches_job tools/command/native_contrib_policy.c # pinned maintainer and path gate -->

`zcl_contrib_runner_execute` is the local run. Git and the driver start
with `posix_spawn` on the resolved binary. Nothing is launched through
`/bin/sh`. The driver environment keeps `PATH`, `HOME`, `USER`, `TMPDIR`,
four fixed scrub entries, and one auth variable. Git keeps `PATH`, `HOME`,
and three git settings. Captured text is scrubbed for the same token
shapes as the version probe. The scratch directory is mode `0700`. The
job runs in a detached `git worktree add --detach` at the job's base
commit, and that worktree is removed when the run finishes.

Before a bundle is written, an in-memory diff shield checks size, scope,
and the qualify rules. A refused first pass gets one local repair turn
when the attempt budget allows it and at least 120 seconds of lease
remain. `max_local_attempts` of 0 means two passes: the first try plus
that one repair. The bundle stays on the machine until a pass succeeds.

<!-- claim: file-present tools/command/native_contrib_runner.h # no-shell runner and one repair turn -->

Budgets use the trailing day and the trailing hour.
`zcl_contrib_telemetry_eval_budget` counts events younger than 86400
seconds toward the job, token, and driver-minute caps, and events in the
last hour toward the submission cap. Five local failures in a row (the
default when `circuit_breaker_fails` is 0 or less) set the circuit
breaker and stop new work. `zcl_contrib_pause_set` writes the pause
sentinel at once. Immediate pause stops now. A drain pause finishes the
current card and starts nothing new. `zcl_contrib_pause_clear` resumes.

<!-- claim: file-present tools/command/native_contrib_telemetry.h # trailing budgets and pause sentinel -->

## Impact record and live telemetry

`z23 contrib stats` folds verdict lines and `Z23-Contrib-Key` commit
trailers. The same 40-hex landed commit is stored once.
`z23 contrib stats --verify=true --repo_root=. --ref=origin/main` checks
each landed row against git. The commit must be an ancestor of the ref
and must carry the contribution trailers. `--repo_root` is required when
verify is on. Omitting `--ref` selects `origin/main`. The command still
writes nothing. On a TTY, a clean check prints `[VERIFIED ON <ref>]`. A
failed ancestry or trailer check prints `[MISMATCH: <n> failed]`. Tiers
come from landed slices, distinct areas, and first-try rate:

| Tier | Name | Rule |
|---|---|---|
| 0 | New | Fewer than 3 landed slices |
| 1 | Verified | At least 3 landed slices |
| 2 | Trusted Builder | At least 15 landed slices, 2 distinct areas, and a first-try rate of at least 80% |

`zcl_dev_contrib_append_verdict_jsonl` appends one JSON line and fsyncs
it. The file must be a regular file, mode `0600`, and not a symlink.
`zcl_dev_contrib_format_commit_trailers` writes trailers only for a
landed verdict: `Z23-Contrib-Key` (16 hex characters from the claimant
key), `Z23-Card`, `Z23-Submission-Sha256`, and `Z23-Reviewer` when a
reviewer name survives sanitizing.

The same record is what the leaderboard and `/api/v1/contrib/me` read.
New verdicts also leave on `/api/v1/events` as `event: contrib_verdict`.

<!-- claim: symbol-present zcl_dev_contrib_format_commit_trailers tools/command/native_dev_contrib_verdict.h # landed commit trailers -->
<!-- claim: symbol-present zcl_contrib_stats_verify_args tools/command/native_contrib_stats_verify.c # verify flag, repo root, and ref -->
<!-- claim: symbol-present origin/main tools/command/native_contrib_stats_verify.c # default verify ref -->
<!-- claim: symbol-present ux_stats_verify tools/command/cli_render_contrib_ux.c # TTY verification line -->
<!-- claim: symbol-present zcl_contrib_verify_verdicts_file tools/command/native_contrib_verify.h # ancestry and trailer check -->

## Maintainer card loop

Maintainers harvest, feed, check scope, then record a verdict. All four
steps are C23 in this tree.

1. Harvest a backlog. `zcl_harvest_scan` reads the checkout
   and emits at most one card per owned path. The signals are complexity
   split, doc-claim drift, portability hygiene, and coverage gap. The JSON
   document schema is `zcl.contrib_backlog.v1`. The command is
   `dev.fleet.contrib.harvest`. When `out` is set, the same bytes go to a
   new mode `0600` file.

   ```sh
   z23-dev dev fleet contrib harvest --repo_root=<dir> --out=<backlog.json>
   ```
2. Feed disjoint jobs from that backlog:

   ```sh
   z23-dev dev fleet contrib feed --backlog_file=backlog.json --base_commit=<40-hex>
   ```

   The command is `dev.fleet.contrib.feed`. It skips landed cards and
   unexpired open needs, rejects restricted paths, and keeps owned paths
   disjoint. When pinned maintainers are set, only their open needs count.
   Passing `--harvest_repo=<dir>` (with optional `--max_harvest=<1..64>`)
   instead of `--backlog_file` harvests that repository in-process and
   feeds the projected backlog directly, so refreshing a live feed is one
   native command with no intermediate backlog file. Exactly one of the
   two sources is accepted.
3. `zcl_dev_contrib_inspect_diff` checks the unified diff against the
   job's owned paths. The first refusal wins. Empty diffs, oversized
   diffs, symlinks, submodules, executable modes, binary patches, path
   traversal, restricted paths, out-of-scope paths, non-ASCII added
   lines, Python, and tautological asserts are refused.
4. `zcl_dev_contrib_build_verdict` turns that report into one verdict.
   A landed verdict needs a clean diff, zero gate results, an approve
   review, a 40-lowercase-hex commit, and a positive land sequence.
   The verdict line is the append in the section above.

<!-- claim: symbol-present zcl_harvest_scan tools/command/native_dev_contrib_harvest.h # pure C23 repo-signal harvest -->
<!-- claim: symbol-present dev.fleet.contrib.harvest engine/composition/commands/dev.def # harvest command -->
<!-- claim: symbol-present dev.fleet.contrib.feed engine/composition/commands/dev.def # disjoint volunteer job feed -->
<!-- claim: symbol-present zcl_dev_contrib_inspect_diff tools/command/native_dev_contrib_qualify.h # diff scope guard -->
