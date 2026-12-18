# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
REDSHIFT_UNITS := sim director assets world audio rt_audio capture font look live live_ui studio hotasset mp_net mp_server mp_bots mp_client mp_gpu mp_ui gpu
REDSHIFT_SRCS := $(addprefix apps/skycombat/src/openworld_redshift_,$(addsuffix .c,$(REDSHIFT_UNITS)))
REDSHIFT_SUPPORT_SRCS := \
	platform/modules/util/src/png_writer.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/keccak_p1600_dispatch.c \
	platform/modules/sha3/src/keccak_p1600_x86.c \
	platform/modules/sha3/src/keccak_p1600_arm.c
REDSHIFT_LIVE_OBJS := \
	$(SKYCOMBAT_OBJ_DIR)/src/openworld_live_mod.o \
	$(SKYCOMBAT_OBJ_DIR)/part/pe_admit.o \
	$(SKYCOMBAT_OBJ_DIR)/part/pe_load.o
REDSHIFT_TEST_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/src/openworld_redshift_,$(addsuffix .o,$(REDSHIFT_UNITS))) \
	$(REDSHIFT_LIVE_OBJS) \
	$(addprefix $(SKYCOMBAT_OBJ_DIR)/openworld-features/,$(REDSHIFT_SUPPORT_SRCS:.c=.o))

OPENWORLD_FEATURE_SRCS += $(REDSHIFT_SRCS) $(REDSHIFT_SUPPORT_SRCS)
OPENWORLD_FEATURE_HEADERS += \
	apps/skycombat/include/sky_combat/openworld_redshift.h \
	apps/skycombat/include/sky_combat/openworld_redshift_font.h \
	apps/skycombat/include/sky_combat/openworld_redshift_hotasset.h \
	apps/skycombat/include/sky_combat/openworld_redshift_live.h \
	apps/skycombat/include/sky_combat/openworld_redshift_look.h \
	apps/skycombat/include/sky_combat/openworld_redshift_mp.h \
	apps/skycombat/include/sky_combat/openworld_redshift_rt_audio.h \
	apps/skycombat/include/sky_combat/openworld_redshift_studio.h \
	apps/skycombat/include/sky_combat/rs_live_rules.h
OPENWORLD_FEATURE_TESTS += redshift-test redshift-mp-test
REDSHIFT_PREVIEW_LDFLAGS :=
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
OPENWORLD_FEATURE_LDFLAGS += -lpsapi
REDSHIFT_PREVIEW_LDFLAGS += -mwindows
endif

.PHONY: redshift-test redshift-mp-test
redshift-test: $(BIN_DIR)/test_openworld_redshift$(ZCL_HOST_EXEEXT)
	$<

redshift-mp-test: $(BIN_DIR)/test_openworld_redshift_mp$(ZCL_HOST_EXEEXT)
	$<

$(BIN_DIR)/test_openworld_redshift$(ZCL_HOST_EXEEXT): $(SKYCOMBAT_DIR)/tests/test_openworld_redshift.c \
	$(REDSHIFT_TEST_OBJS) $(Z23RAYLIB_LIB) $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(filter %.c %.o %.a,$^) $(OPENWORLD_FEATURE_LDFLAGS) $(SKYCOMBAT_HOST_LIBS) -o $@

$(BIN_DIR)/test_openworld_redshift_mp$(ZCL_HOST_EXEEXT): $(SKYCOMBAT_DIR)/tests/test_openworld_redshift_mp.c \
	$(REDSHIFT_TEST_OBJS) $(Z23RAYLIB_LIB) $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(filter %.c %.o %.a,$^) $(OPENWORLD_FEATURE_LDFLAGS) $(SKYCOMBAT_HOST_LIBS) -o $@
