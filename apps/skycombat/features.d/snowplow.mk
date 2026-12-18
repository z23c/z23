# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
OPENWORLD_FEATURE_SRCS += \
	apps/skycombat/src/openworld_snowplow_sim.c \
	apps/skycombat/src/openworld_snowplow_gpu.c \
	platform/modules/util/src/png_writer.c \
	platform/modules/base/src/safe_alloc.c
OPENWORLD_FEATURE_HEADERS += apps/skycombat/include/sky_combat/openworld_snowplow.h
OPENWORLD_FEATURE_TESTS += snowplow-test

SNOWPLOW_TEST_BIN := $(BIN_DIR)/test_openworld_snowplow
SNOWPLOW_TEST_CPPFLAGS := \
	-Icontexts/commons/packages/zvisualregress/include \
	-Icontexts/commons/packages/zcontract/include
SNOWPLOW_TEST_SUPPORT_SRCS := \
	contexts/commons/packages/zvisualregress/src/zvisualregress.c \
	contexts/commons/packages/zcontract/src/zcontract.c \
	contexts/commons/packages/zcontract/src/asset.c \
	contexts/commons/packages/zcontract/src/budget.c \
	contexts/commons/packages/zcontract/src/coords.c \
	contexts/commons/packages/zcontract/src/tick.c
SNOWPLOW_TEST_SUPPORT_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/snowplow_test/,$(SNOWPLOW_TEST_SUPPORT_SRCS:.c=.o))

$(SNOWPLOW_TEST_SUPPORT_OBJS): $(SKYCOMBAT_OBJ_DIR)/snowplow_test/%.o: %.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_CFLAGS) $(SNOWPLOW_TEST_CPPFLAGS) -c $< -o $@

$(SNOWPLOW_TEST_BIN): $(SKYCOMBAT_DIR)/tests/test_openworld_snowplow.c \
	$(SKYCOMBAT_OBJ_DIR)/src/openworld_snowplow_sim.o $(SNOWPLOW_TEST_SUPPORT_OBJS) \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(SNOWPLOW_TEST_CPPFLAGS) \
		$(SKYCOMBAT_DIR)/tests/test_openworld_snowplow.c \
		$(SKYCOMBAT_OBJ_DIR)/src/openworld_snowplow_sim.o \
		$(SNOWPLOW_TEST_SUPPORT_OBJS) -lm -o $@

.PHONY: snowplow-test
snowplow-test: $(SNOWPLOW_TEST_BIN)
	$(SNOWPLOW_TEST_BIN)
