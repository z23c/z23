<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# `apps/skycombat/features.d/` — OpenWorld Drop-In Build Fragments

## Purpose

Drop one `<feature>.mk` file here to wire a new OpenWorld feature into
`z23-openworld` without editing [`../skycombat.mk`](../skycombat.mk).
[`../skycombat.mk`](../skycombat.mk) automatically includes
`$(sort $(wildcard $(SKYCOMBAT_DIR)/features.d/*.mk))` in deterministic sorted
order, eliminating hot-file merge conflicts across parallel OpenWorld slices.

## Allowed Extension Variables

Fragments may only append (`+=`) to the five OpenWorld feature hook variables
initialized empty by [`../skycombat.mk`](../skycombat.mk):

| Variable | Effect |
| --- | --- |
| `OPENWORLD_FEATURE_CPPFLAGS` | Appended to `OPENWORLD_CFLAGS` (e.g. `-Icontexts/commons/packages/<pkg>/include`, `-D...`). Never added to `SKYCOMBAT_CFLAGS`. |
| `OPENWORLD_FEATURE_SRCS` | Deduplicated (`$(sort ...)`) and compiled into `z23-openworld`. Supports both `apps/skycombat/.../*.c` (built into `OPENWORLD_APP_OBJS`) and external `contexts/commons/packages/.../*.c` or `platform/.../*.c` (built into `$(SKYCOMBAT_OBJ_DIR)/openworld-features/` so they never collide with `SKYCOMBAT_SUPPORT_OBJS`). |
| `OPENWORLD_FEATURE_HEADERS` | Excluded from `SKYCOMBAT_GAME_HEADERS` so OpenWorld-only headers placed under `apps/skycombat/include/sky_combat/` never leak into `make print-game-closure` or the seeded `z23-skycombat` package. |
| `OPENWORLD_FEATURE_TESTS` | Target names aggregated under `make -f apps/skycombat/skycombat.mk openworld-feature-tests` (avoids node/Tor bootstrap in the top-level `Makefile`). |
| `OPENWORLD_FEATURE_LDFLAGS` | Appended to the `$(OPENWORLD_IMAGE)` (`z23-openworld`) link line before `$(SKYCOMBAT_HOST_LIBS)`. |

## Boundary Rules

- **Zero `core/` or `engine/` dependencies:** `apps/skycombat/` is a separate
  C23 program (`apps/AGENTS.md`). Fragments must never add `-Icore/...`,
  `-Iengine/...`, sources from `core/` or `engine/`, or links against node
  archives.
- **Zero impact on `z23-skycombat` closure:** Fragments must never mutate
  `SKYCOMBAT_CFLAGS`, `SKYCOMBAT_GAME_SRCS`, `SKYCOMBAT_SUPPORT_SRCS`,
  `SKYCOMBAT_GAME_HEADERS`, `SKYCOMBAT_MAKE_INPUTS`, or `SKYCOMBAT_HOST_LIBS`.
  `make print-game-closure` must remain byte-for-byte unchanged and contain no
  external files outside [`../zcode-seed.def`](../zcode-seed.def).
- **No recursive wildcards:** Name every source and header explicitly.
- **Deterministic naming:** Use a short lowercase filename
  (e.g. `10_bowling.mk` or `audio_bus.mk`). Because fragments are sorted with
  `$(sort ...)`, avoid order-dependent side effects.
- **Cross-build safety:** Any platform-specific `OPENWORLD_FEATURE_LDFLAGS`
  must guard on `ZCL_HOST_OS` so `make openworld-windows` keeps passing.

## Example Fragment

```makefile
# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
OPENWORLD_FEATURE_CPPFLAGS += -Icontexts/commons/packages/zexample/include
OPENWORLD_FEATURE_SRCS += \
	apps/skycombat/src/openworld_example.c \
	contexts/commons/packages/zexample/src/zexample.c
OPENWORLD_FEATURE_HEADERS += apps/skycombat/include/sky_combat/openworld_example.h
OPENWORLD_FEATURE_TESTS += test-openworld-example

.PHONY: test-openworld-example
test-openworld-example: $(BIN_DIR)/test-openworld-example
	$<

$(BIN_DIR)/test-openworld-example: apps/skycombat/tests/test_example.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $< $(SKYCOMBAT_HOST_LIBS) -o $@
```
