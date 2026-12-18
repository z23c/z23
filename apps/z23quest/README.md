<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Z23 Progress Quest

A standalone C23 terminal dashboard and local order checklist. It recommends
what to do next; it does not dispatch agents, submit work, or deploy software.
No node headers, core or engine linkage, external libraries, services or timers.
The host interface is POSIX (Linux/macOS), alongside ISO C23 source.

Build with `devbuild --wait make -C apps/z23quest all test` from the repository.
Clang must support `-std=c23`. Tests use ASan/UBSan and check every box line
in all five views, including long orders, for exactly 80 visual columns.
`make -C apps/z23quest clean` removes both executables.

```
z23-quest --demo --no-color
z23-quest --demo --sheet --no-color
z23-quest --demo --boss --no-color
z23-quest --demo --drift --no-color
z23-quest --party --lanes ~/.z23/lanes
z23-quest --drift --watch
z23-quest --steer 1
z23-quest --repo . --order 'Verify the new app'
z23-quest --complete 'new app'
z23-quest --autopilot
z23-quest --watch
```

`--help` lists all options. Default hero: Rhett; `--hero 'Z23 Sovereign'`
changes the saved hero. Names use the character module's printable ASCII
name alphabet. Orders are printable ASCII, up to 159 bytes, at most 24;
newest orders appear first. Completion requires one unique active substring.
Newly completed deeds move to the front, preserving active order priorities;
legacy deeds retain their saved order until new completions arrive.
Adding an order awards 5 local XP; completing one awards 25, once. Every
100 XP gains a level. Viewing does not manufacture XP or witnessed deeds.
Completed deeds are a local checklist, never evidence of accepted node work.

Boss Raid names the first active local order, falling back to
`LAUNCH NEW z23.sh CITADEL`. HP is the percentage of local orders remaining;
completed deeds are loot and the last hit. This is a local milestone model,
not imported native fleet acceptance. Crossroads shows this HP and a drift
heuristic: 20 percentage points per extra active order beyond one and extra
dirty lane beyond one, capped at 100%. A zero reading means this heuristic
is on target; it does not prove fleet alignment. Doors 1, 2 and 3 record
focus on the boss, finishing the current lane, or reviewing the backlog.
`--steer 1|2|3` saves the selected door and grants 5 XP when the choice
changes; repeating the same door grants no XP. In `--drift --watch`, press
1, 2 or 3 without Enter to save a choice. Demo rejects mutation options.

State defaults to `~/.z23/quest/character.json`; `--state PATH` overrides it.
Writes use a private temporary file and atomic rename, under a sibling
advisory lock. Commands serialize read/modify/save; watch reloads atomically.
The sibling `orders.log` stores escaped JSON strings. Log append precedes
state save: a crash can leave an extra log entry. State and log are local
records, not native task authorities. Corrupt state is refused, never reset.
JSON loading accepts the app's versioned canonical key order, not arbitrary
reordered JSON. Demo uses fixed data and never reads or saves character state.
Old version-one saves without the optional trailing `steer` field still load.

Disk free space uses statvfs (GiB, labeled GB in compact display), CPUs use
sysconf, and lanes use Git status without a shell. Party lists up to eight
observed lane names, CPU cores, free disk, themed gear and completed deeds.
Gear is cosmetic, not installed-tool detection. Dirty and clean lane counts
are observations, not lease, activity or readiness proofs. Errors are omitted.
The 60 GiB display guard is a warning indicator; actual builds still require
host admission and its current reserve. Autopilot cannot authorize a build.

Live bars measure source-indicator presence (two explicitly named files per
area in zq_scan.c), not acceptance or feature completion. The test bar is
fixture coverage, not a claim tests passed. Demo bars are illustrative fixed values.
Only injected local orders are tracked; native fleet tasks are not imported.
The dashboard shows up to six active orders; --sheet shows the full checklist.

The deterministic seed is hero name, 2000-01-01 12:00:00, location (0,0).
`character_sheet_derive()` supplies six scores totaling exactly 72, floor-based
modifiers and the SHA3 root. The UI exposes no derivation flavor text.
Terminal policy: emitted pictographs use two cells, text symbols and border
characters one; unsupported path glyphs and controls render as `?`. Orders
and hero names are ASCII. Terminal emoji fonts can differ in cell treatment.
`--no-color` is accepted; all output is uncolored. Watch refreshes every two
seconds and restores terminal settings on q, EOF, SIGINT, SIGTERM or SIGHUP.
Every live view omits attribution text; credits remain here, in source headers,
in ATTRIBUTIONS.md and in `--credits`.

Progress Quest by Eric Fredricksen (2002), http://progressquest.com/;
pq-cli by Marcin Kurczewski (`rr-`), https://github.com/rr-/pq-cli (MIT License).

This work includes material taken from the System Reference Document 5.1
("SRD 5.1") by Wizards of the Coast LLC and available at
https://dnd.wizards.com/resources/systems-reference-document. The SRD 5.1 is
licensed under the Creative Commons Attribution 4.0 International License
available at https://creativecommons.org/licenses/by/4.0/legalcode.

The six ability names, floor((score - 10) / 2), and fixed 72-point total are
used; no non-SRD Product Identity. See ATTRIBUTIONS.md and `--credits`.
