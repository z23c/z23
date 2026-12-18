# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# Drop-in OpenWorld live binary-object hot-linker feature fragment.

OPENWORLD_FEATURE_CPPFLAGS += -Iapps/skycombat/part
OPENWORLD_FEATURE_SRCS += \
	apps/skycombat/src/openworld_live_mod.c \
	apps/skycombat/part/pe_admit.c \
	apps/skycombat/part/pe_load.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/keccak_p1600_dispatch.c \
	platform/modules/sha3/src/keccak_p1600_x86.c \
	platform/modules/sha3/src/keccak_p1600_arm.c \
	platform/modules/base/src/cleanse.c
OPENWORLD_FEATURE_HEADERS += apps/skycombat/include/sky_combat/openworld_live_mod.h
OPENWORLD_FEATURE_TESTS += test-openworld-live-mod

TEST_OPENWORLD_LIVE_MOD_BIN := $(BIN_DIR)/test-openworld-live-mod
TEST_OPENWORLD_LIVE_MOD_SRCS := \
	apps/skycombat/tests/test_openworld_live_mod.c \
	apps/skycombat/src/openworld_live_mod.c \
	apps/skycombat/part/pe_admit.c \
	apps/skycombat/part/pe_load.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/keccak_p1600_dispatch.c \
	platform/modules/sha3/src/keccak_p1600_x86.c \
	platform/modules/sha3/src/keccak_p1600_arm.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/safe_alloc.c

.PHONY: test-openworld-live-mod
test-openworld-live-mod: $(OPENWORLD_MODULE_PLAN) $(OPENWORLD_MODULE_BUILD_BIN) $(TEST_OPENWORLD_LIVE_MOD_BIN)
	$(TEST_OPENWORLD_LIVE_MOD_BIN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_PLAN)

$(TEST_OPENWORLD_LIVE_MOD_BIN): $(TEST_OPENWORLD_LIVE_MOD_SRCS) \
	apps/skycombat/include/sky_combat/openworld_live_mod.h \
	apps/skycombat/include/sky_combat/rs_live_rules.h \
	apps/skycombat/include/game_module_abi.h \
	apps/skycombat/part/pe_load.h \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(TEST_OPENWORLD_LIVE_MOD_SRCS) $(SKYCOMBAT_HOST_LIBS) -o $@
