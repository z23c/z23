# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# OpenWorld headers for the authoritative world server. The two program
# entry points stay out of OPENWORLD_FEATURE_SRCS: each has its own main().

OPENWORLD_FEATURE_HEADERS += \
	apps/skycombat/include/sky_combat/world_aoi.h \
	apps/skycombat/include/sky_combat/world_flight.h \
	apps/skycombat/include/sky_combat/world_metrics.h \
	apps/skycombat/include/sky_combat/world_roster.h \
	apps/skycombat/include/sky_combat/world_server.h
OPENWORLD_FEATURE_TESTS += test-world-roster test-world-metrics test-world-flight-aoi test-world-server

WORLD_CPPFLAGS := -Iplatform/modules/znetplay/include -Iplatform/modules/codec/include \
	-DZCL_CRC32C_PORTABLE_ONLY
WORLD_SOCKET_LIBS :=
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
WORLD_SOCKET_LIBS := -lws2_32
endif
WORLD_SERVER_LIBS := $(WORLD_SOCKET_LIBS)
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
WORLD_SERVER_LIBS += -lbcrypt
endif

WORLD_CODEC_SRCS := \
	platform/modules/codec/src/cursor.c \
	platform/modules/util/src/crc32c.c \
	platform/modules/znetplay/src/z23_world_wire_v1.c \
	platform/modules/znetplay/src/znetplay_delta.c \
	platform/modules/znetplay/src/znetplay_delta_decode.c \
	platform/modules/znetplay/src/znetplay_input_bundle.c \
	platform/modules/znetplay/src/znetplay_transform.c
WORLD_PLAYTEST_SRCS := contexts/commons/packages/zplaytest/src/zplaytest.c
WORLD_SHA3_SRCS := platform/modules/sha3/src/sha3.c
WORLD_SIM_SRCS := \
	$(SKYCOMBAT_DIR)/src/world_aoi.c \
	$(SKYCOMBAT_DIR)/src/world_flight.c \
	$(SKYCOMBAT_DIR)/src/world_metrics.c \
	$(SKYCOMBAT_DIR)/src/world_roster.c \
	$(SKYCOMBAT_DIR)/src/world_server.c

WORLD_SERVER_BIN := $(BIN_DIR)/z23-world-server
WORLD_HEADLESS_BIN := $(BIN_DIR)/z23-world-headless
WORLD_ROSTER_TEST_BIN := $(BIN_DIR)/test-world-roster
WORLD_METRICS_TEST_BIN := $(BIN_DIR)/test-world-metrics
WORLD_FLIGHT_TEST_BIN := $(BIN_DIR)/test-world-flight-aoi
WORLD_SERVER_TEST_BIN := $(BIN_DIR)/test-world-server

.PHONY: world-server world-headless test-world-roster test-world-metrics \
	test-world-flight-aoi test-world-server

world-server: $(WORLD_SERVER_BIN)
world-headless: $(WORLD_HEADLESS_BIN)
test-world-roster: $(WORLD_ROSTER_TEST_BIN)
	$(WORLD_ROSTER_TEST_BIN)
test-world-metrics: $(WORLD_METRICS_TEST_BIN)
	$(WORLD_METRICS_TEST_BIN)
test-world-flight-aoi: $(WORLD_FLIGHT_TEST_BIN)
	$(WORLD_FLIGHT_TEST_BIN)
test-world-server: $(WORLD_SERVER_TEST_BIN)
	$(WORLD_SERVER_TEST_BIN)

$(WORLD_ROSTER_TEST_BIN): $(SKYCOMBAT_DIR)/tests/test_world_roster.c \
	$(SKYCOMBAT_DIR)/src/world_roster.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SOCKET_LIBS) -o $@

$(WORLD_METRICS_TEST_BIN): $(SKYCOMBAT_DIR)/tests/test_world_metrics.c \
	$(SKYCOMBAT_DIR)/src/world_metrics.c $(WORLD_PLAYTEST_SRCS) \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SOCKET_LIBS) -o $@

$(WORLD_FLIGHT_TEST_BIN): $(SKYCOMBAT_DIR)/tests/test_world_flight_aoi.c \
	$(SKYCOMBAT_DIR)/src/world_flight.c $(SKYCOMBAT_DIR)/src/world_aoi.c \
	$(WORLD_CODEC_SRCS) $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SOCKET_LIBS) -o $@

$(WORLD_SERVER_TEST_BIN): $(SKYCOMBAT_DIR)/tests/test_world_server.c $(WORLD_SIM_SRCS) \
	$(WORLD_CODEC_SRCS) $(WORLD_SHA3_SRCS) $(WORLD_PLAYTEST_SRCS) \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SOCKET_LIBS) -o $@

$(WORLD_SERVER_BIN): $(SKYCOMBAT_DIR)/src/world_server_main.c $(WORLD_SIM_SRCS) \
	$(WORLD_CODEC_SRCS) $(WORLD_SHA3_SRCS) $(WORLD_PLAYTEST_SRCS) \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SERVER_LIBS) -o $@

$(WORLD_HEADLESS_BIN): $(SKYCOMBAT_DIR)/src/world_headless_client.c \
	$(SKYCOMBAT_DIR)/src/world_metrics.c $(WORLD_CODEC_SRCS) $(WORLD_PLAYTEST_SRCS) \
	$(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(WORLD_CPPFLAGS) $(filter %.c,$^) -lm $(WORLD_SOCKET_LIBS) -o $@
