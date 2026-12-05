# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0

ZCL_SUBSYSTEMS := gamelink encoding base json_pointer sha3 blobmerkle slhdsa factoryproof fdt astro
ZCL_SUB_GROUPS_gamelink := test_directlink_addr test_directlink_policy \
	test_directlink_offer test_directlink_punch test_directlink_channel \
	test_directlink_channel_wire test_directlink_net test_directlink_route
ZCL_SUB_GROUPS_encoding := test_hex_codec test_bech32m test_test_str_money_codecs
ZCL_SUB_GROUPS_base := test_base_foundation
ZCL_SUB_GROUPS_json_pointer := test_json_pointer
ZCL_SUB_GROUPS_sha3 := test_sha3_stream
ZCL_SUB_GROUPS_blobmerkle := test_blobmerkle
ZCL_SUB_GROUPS_slhdsa := test_slhdsa
ZCL_SUB_GROUPS_factoryproof := test_factoryproof
ZCL_SUB_GROUPS_fdt := test_test_fdt
ZCL_SUB_GROUPS_astro := test_astro

ZCL_SUB_SRCS_gamelink := $(wildcard engine/modules/gamelink/src/*.c) \
	$(addprefix core/modules/crypto/src/,chacha20poly1305.c hkdf_sha3.c hmac_sha3.c simd_dispatch.c) \
	platform/modules/codec/src/cursor.c platform/modules/sha3/src/sha3.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/cleanse.c platform/modules/base/src/safe_alloc.c \
	platform/modules/support/src/log_throttle.c platform/modules/base/src/log_level.c
ZCL_SUB_SRCS_encoding := platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/encoding/src/utilmoneystr.c platform/modules/util/src/bech32m.c
ZCL_SUB_SRCS_base := platform/modules/base/src/cleanse.c \
	tests/harness/src/base_foundation_cleanse_probe.c
ZCL_SUB_SRCS_json_pointer := platform/modules/util/src/json_pointer.c \
	platform/modules/json/src/json.c platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_sha3 := platform/modules/sha3/src/sha3.c
ZCL_SUB_SRCS_blobmerkle := platform/modules/blobmerkle/src/blobmerkle.c \
	platform/modules/codec/src/cursor.c platform/modules/sha3/src/sha3.c
ZCL_SUB_SRCS_slhdsa := $(filter-out platform/modules/slhdsa/src/slhdsa_envelope.c,$(wildcard platform/modules/slhdsa/src/*.c)) \
	platform/modules/sha3/src/sha3.c platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_factoryproof := platform/modules/factoryproof/src/factoryproof.c \
	$(wildcard platform/modules/slhdsa/src/*.c) platform/modules/codec/src/cursor.c \
	platform/modules/sha3/src/sha3.c platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_fdt := platform/modules/fdt/src/fdt.c
ZCL_SUB_TEST_SRCS_fdt := tests/harness/src/test_fdt.c
ZCL_SUB_SRCS_astro := $(wildcard platform/modules/astro/src/*.c)

# test_core.h uses the tracked SQLite declarations. These binaries do not link SQLite.
ZCL_SUB_INCLUDES := -Itests/harness/include -Ivendor/include \
	$(addprefix -Iplatform/modules/,$(addsuffix /include,base platform util))
ZCL_SUB_INCLUDES_gamelink := -Iengine/modules/gamelink/include \
	-Iengine/modules/fleetledger/include -Icore/modules/crypto/include \
	$(addprefix -Iplatform/modules/,$(addsuffix /include,codec sha3 support))
ZCL_SUB_INCLUDES_encoding := -Iplatform/modules/encoding/include -Icore/modules/core/include
ZCL_SUB_INCLUDES_json_pointer := -Iplatform/modules/json/include
ZCL_SUB_INCLUDES_sha3 := -Icore/modules/crypto/include -Iplatform/modules/sha3/include
ZCL_SUB_INCLUDES_blobmerkle := $(addprefix -Iplatform/modules/,$(addsuffix /include,blobmerkle codec sha3))
ZCL_SUB_INCLUDES_slhdsa := $(addprefix -Iplatform/modules/,$(addsuffix /include,slhdsa sha3))
ZCL_SUB_INCLUDES_factoryproof := $(addprefix -Iplatform/modules/,$(addsuffix /include,factoryproof slhdsa codec sha3))
ZCL_SUB_INCLUDES_fdt := -Iplatform/modules/fdt/include
ZCL_SUB_INCLUDES_astro := -Iplatform/modules/astro/include
ZCL_SUB_CFLAGS = -std=c23 -O2 -Wall -Wextra -Werror -Werror=sign-compare \
	-D_POSIX_C_SOURCE=200809L -DZCL_TESTING $(ZCL_PLATFORM_CPPFLAGS)
ZCL_SUB_LIBS_gamelink = $(if $(ZCL_HOST_WINDOWS),-lws2_32 -l:libwinpthread.a,-pthread)
ZCL_SUB_LIBS_sha3 = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_slhdsa = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_factoryproof =
ZCL_SUB_LIBS_fdt =
ZCL_SUB_LIBS_astro =
ZCL_SUB_COMMA := ,
ZCL_SUB_LDFLAGS = $(if $(filter Darwin,$(ZCL_HOST_OS)),-Wl$(ZCL_SUB_COMMA)-dead_strip,-Wl$(ZCL_SUB_COMMA)--gc-sections)
ZCL_SUB_EXEEXT = $(if $(ZCL_HOST_WINDOWS),.exe)

.PHONY: t-sub t-sub-list
t-sub-list:
	@$(foreach sub,$(ZCL_SUBSYSTEMS),printf '%s\n' '$(sub): $(ZCL_SUB_GROUPS_$(sub))';)

ifneq ($(filter t-sub,$(MAKECMDGOALS)),)
ZCL_SUB_SELECTED := $(strip $(SUB))
ifeq ($(ZCL_SUB_SELECTED),)
$(error t-sub requires SUB=<name>; use make t-sub-list)
endif
ifneq ($(words $(ZCL_SUB_SELECTED)),1)
$(error t-sub requires a single subsystem; use make t-sub-list)
endif
ifeq ($(filter $(ZCL_SUBSYSTEMS),$(ZCL_SUB_SELECTED)),)
$(error unknown t-sub subsystem '$(SUB)'; use make t-sub-list)
endif
t-sub: private export ZCL_SUB_TEST_ONLY := $(ONLY)
t-sub: $(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT) $(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED).inputs.txt
	@"$(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT)" "$$ZCL_SUB_TEST_ONLY"
endif

define zcl_sub_rules
ZCL_SUB_OBJS_$(1) := $$(sort $$(patsubst %.c,$(BUILD_DIR)/sub-obj/$(1)/%.o, \
	$$(ZCL_SUB_SRCS_$(1)) tests/harness/src/test_sub_main.c \
	$$(if $$(ZCL_SUB_TEST_SRCS_$(1)),$$(ZCL_SUB_TEST_SRCS_$(1)), \
		$$(addprefix tests/harness/src/,$$(addsuffix .c,$$(ZCL_SUB_GROUPS_$(1)))))))

-include $$(ZCL_SUB_OBJS_$(1):.o=.d)

$(BUILD_DIR)/sub-obj/$(1)/tests/harness/src/test_sub_main.o: private ZCL_SUB_MAIN_FLAGS := \
	'-DZCL_SUB_NAME="$(1)"' '-DZCL_SUB_TESTS=$(foreach group,$(ZCL_SUB_GROUPS_$(1)),ZCL_SUB_GROUP($(group)))'

$(BUILD_DIR)/sub-obj/$(1)/%.o: %.c tools/dev/test_subsystems.mk Makefile
	@mkdir -p "$$(@D)"
	$$(CC) $$(ZCL_SUB_CFLAGS) $$(ZCL_SUB_INCLUDES) $$(ZCL_SUB_INCLUDES_$(1)) $$(ZCL_SUB_MAIN_FLAGS) \
		-ffunction-sections -fdata-sections -MMD -MP -c "$$<" -o "$$@"

$(BIN_DIR)/test_sub_$(1)$(ZCL_SUB_EXEEXT): $$(ZCL_SUB_OBJS_$(1))
	@mkdir -p "$$(@D)"
	$$(CC) $$(ZCL_PLATFORM_CPPFLAGS) $$(ZCL_SUB_LDFLAGS) -o "$$@" $$^ $$(ZCL_SUB_LIBS_$(1))

$(BIN_DIR)/test_sub_$(1).inputs.txt: $$(ZCL_SUB_OBJS_$(1))
	@mkdir -p "$$(@D)"
	@printf '%s\n' $$^ > "$$@"
endef
$(foreach sub,$(ZCL_SUBSYSTEMS),$(eval $(call zcl_sub_rules,$(sub))))
