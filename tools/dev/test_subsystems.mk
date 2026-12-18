# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0

ZCL_SHA3_KECCAK_SRCS := $(addprefix platform/modules/sha3/src/,sha3.c keccak_p1600_dispatch.c keccak_p1600_x86.c keccak_p1600_arm.c)

ZCL_SUBSYSTEMS := gamelink encoding base json json_pointer sha3 blobmerkle slhdsa factoryproof fdt astro codec support rvemu rvplat varint hmac crc32c \
	fleet_typed_index compiler_diag watcher_record
ZCL_SUB_GROUPS_gamelink := test_directlink_addr test_directlink_policy \
	test_directlink_offer test_directlink_punch test_directlink_channel \
	test_directlink_channel_wire test_directlink_net test_directlink_route
ZCL_SUB_GROUPS_encoding := test_hex_codec test_bech32m test_test_str_money_codecs
ZCL_SUB_GROUPS_base := test_base_foundation
ZCL_SUB_GROUPS_json := test_json
ZCL_SUB_GROUPS_json_pointer := test_json_pointer
ZCL_SUB_GROUPS_sha3 := test_sha3_stream
ZCL_SUB_GROUPS_blobmerkle := test_blobmerkle
ZCL_SUB_GROUPS_slhdsa := test_slhdsa
ZCL_SUB_GROUPS_factoryproof := test_factoryproof
ZCL_SUB_GROUPS_fdt := test_test_fdt
ZCL_SUB_GROUPS_astro := test_astro
ZCL_SUB_GROUPS_codec := test_codec_cursor test_byte_order_codec
ZCL_SUB_GROUPS_support := test_log_throttle
ZCL_SUB_GROUPS_rvemu := test_rvemu
ZCL_SUB_GROUPS_rvplat := test_rvplat
ZCL_SUB_GROUPS_varint := test_varint_codec
ZCL_SUB_GROUPS_hmac := test_hmac_sha512_kat_rfc4231_jefe \
	test_hmac_sha512_kat_oversized_key test_hmac_sha512_empty_message \
	test_hmac_sha512_multiblock_stateful_write \
	test_hmac_sha512_key_len_128_boundary
ZCL_SUB_GROUPS_crc32c := test_crc32c
ZCL_SUB_GROUPS_fleet_typed_index := test_fleet_typed_index
ZCL_SUB_GROUPS_compiler_diag := test_compiler_diag
ZCL_SUB_GROUPS_watcher_record := test_watcher_record

ZCL_SUB_SRCS_gamelink := $(wildcard engine/modules/gamelink/src/*.c) \
	engine/composition/src/boot_mesh_buffer_budget.c engine/services/src/mesh_buffer_budget.c \
	platform/modules/base/src/result.c platform/modules/platform/src/socket_batch.c \
	$(addprefix core/modules/crypto/src/,chacha20poly1305.c hkdf_sha3.c hmac_sha3.c simd_dispatch.c) \
	platform/modules/codec/src/cursor.c platform/modules/sha3/src/sha3.c platform/modules/sha3/src/shake_wrap.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/cleanse.c platform/modules/base/src/safe_alloc.c \
	platform/modules/support/src/log_throttle.c platform/modules/base/src/log_level.c
ZCL_SUB_SRCS_encoding := platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/encoding/src/utilmoneystr.c platform/modules/util/src/bech32m.c
ZCL_SUB_SRCS_base := platform/modules/base/src/cleanse.c \
	tests/harness/src/base_foundation_cleanse_probe.c
ZCL_SUB_SRCS_json := tools/command/native_devagent_codex_goal.c \
	tools/command/native_devagent_codex_observation.c platform/modules/json/src/json.c \
	platform/modules/base/src/safe_alloc.c platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c core/modules/crypto/src/sha256.c \
	contexts/commons/packages/zutf8/src/zutf8.c
ZCL_SUB_TEST_SRCS_json := $(addprefix tests/harness/src/,test_json.c \
	json_failure_retirement_observer.c json_codex_goal.c json_codex_observation.c json_codex_passive.c)
ZCL_SUB_SRCS_json_pointer := platform/modules/util/src/json_pointer.c \
	platform/modules/json/src/json.c platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_sha3 := platform/modules/sha3/src/sha3.c
ZCL_SUB_SRCS_blobmerkle := platform/modules/blobmerkle/src/blobmerkle.c \
	platform/modules/codec/src/cursor.c platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/keccak_p1600_dispatch.c \
	platform/modules/sha3/src/keccak_p1600_x86.c \
	platform/modules/sha3/src/keccak_p1600_arm.c \
	platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_slhdsa := $(filter-out platform/modules/slhdsa/src/slhdsa_envelope.c,$(wildcard platform/modules/slhdsa/src/*.c)) \
	$(ZCL_SHA3_KECCAK_SRCS) platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_factoryproof := platform/modules/factoryproof/src/factoryproof.c \
	$(wildcard platform/modules/slhdsa/src/*.c) platform/modules/codec/src/cursor.c \
	$(ZCL_SHA3_KECCAK_SRCS) platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_fdt := platform/modules/fdt/src/fdt.c
ZCL_SUB_TEST_SRCS_fdt := tests/harness/src/test_fdt.c
ZCL_SUB_SRCS_astro := $(wildcard platform/modules/astro/src/*.c)
ZCL_SUB_SRCS_codec := platform/modules/codec/src/cursor.c
ZCL_SUB_SRCS_support := $(filter-out platform/modules/support/src/pagelocker.c,$(wildcard platform/modules/support/src/*.c))
ZCL_SUB_SRCS_rvemu := $(wildcard platform/modules/rvemu/src/*.c) \
	core/modules/crypto/src/sha256.c platform/modules/base/src/log_level.c
ZCL_SUB_TEST_SRCS_rvemu := tests/harness/src/test_rvemu.c \
	tests/harness/src/test_rvemu_translate.c tests/harness/src/test_rvemu_sys.c \
	tests/harness/src/test_rvemu_vm.c
ZCL_SUB_SRCS_rvplat := $(wildcard platform/modules/rvplat/src/*.c)
ZCL_SUB_SRCS_varint := platform/modules/util/src/varint_codec.c
ZCL_SUB_SRCS_hmac := core/modules/crypto/src/hmac_sha512.c \
	core/modules/crypto/src/sha512.c platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_crc32c := platform/modules/util/src/crc32c.c
ZCL_SUB_SRCS_fleet_typed_index := tools/command/native_fleet_typed_index.c \
	platform/modules/json/src/json.c platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c
ZCL_SUB_SRCS_compiler_diag := tools/command/compiler_diag.c contexts/commons/packages/zutf8/src/zutf8.c
ZCL_SUB_SRCS_watcher_record := platform/modules/platform/src/watcher_record.c
ZCL_SUB_TEST_SRCS_hmac := tests/harness/src/test_hmac_sha512_kat.c
# Runtime files the subsystem opens. Sorted, deduped, relative. The verdict
# closure hashes every inputs.txt line, so a fixture edit cannot warm-skip.
ZCL_SUB_EXTRA_INPUTS_rvemu := $(sort $(wildcard tests/fixtures/riscv-tests/MANIFEST tests/fixtures/riscv-tests/*.bin))

# test_core.h uses the tracked SQLite declarations. These binaries do not link SQLite.
ZCL_SUB_INCLUDES := -Itests/harness/include -Ivendor/include \
	$(addprefix -Iplatform/modules/,$(addsuffix /include,base platform util))
ZCL_SUB_INCLUDES_gamelink := -Iengine/modules/gamelink/include \
	-Iengine/modules/fleetledger/include -Iengine/composition/include \
	-Iengine/services/include -Icontexts/commons/modules/vcs/include \
	-Icore/modules/crypto/include \
	-Icore/modules/net/include \
	$(addprefix -Iplatform/modules/,$(addsuffix /include,codec sha3 support))
ZCL_SUB_INCLUDES_encoding := -Iplatform/modules/encoding/include -Icore/modules/core/include
ZCL_SUB_INCLUDES_json := -Itools -Iplatform/modules/json/include \
	-Icore/modules/crypto/include -Icontexts/commons/packages/zutf8/include
ZCL_SUB_INCLUDES_json_pointer := -Iplatform/modules/json/include
ZCL_SUB_INCLUDES_sha3 := -Icore/modules/crypto/include -Iplatform/modules/sha3/include
ZCL_SUB_INCLUDES_blobmerkle := $(addprefix -Iplatform/modules/,$(addsuffix /include,base blobmerkle codec sha3))
ZCL_SUB_INCLUDES_slhdsa := $(addprefix -Iplatform/modules/,$(addsuffix /include,slhdsa sha3))
ZCL_SUB_INCLUDES_factoryproof := $(addprefix -Iplatform/modules/,$(addsuffix /include,factoryproof slhdsa codec sha3))
ZCL_SUB_INCLUDES_fdt := -Iplatform/modules/fdt/include
ZCL_SUB_INCLUDES_astro := -Iplatform/modules/astro/include
ZCL_SUB_INCLUDES_codec := -Iplatform/modules/codec/include -Icore/modules/crypto/include
ZCL_SUB_INCLUDES_support := -Iplatform/modules/support/include
ZCL_SUB_INCLUDES_rvemu := -Iplatform/modules/rvemu/include -Icore/modules/crypto/include
ZCL_SUB_INCLUDES_rvplat := -Iplatform/modules/rvplat/include
ZCL_SUB_INCLUDES_hmac := -Icore/modules/crypto/include -Iplatform/modules/support/include
ZCL_SUB_INCLUDES_fleet_typed_index := -Itools -Iplatform/modules/json/include
ZCL_SUB_INCLUDES_compiler_diag := -Itools -Icontexts/commons/packages/zutf8/include
ZCL_SUB_CFLAGS = -std=c23 -O2 -Wall -Wextra -Werror -Werror=sign-compare \
	-D_POSIX_C_SOURCE=200809L -DZCL_TESTING $(ZCL_PLATFORM_CPPFLAGS)
ZCL_SUB_LIBS_gamelink = $(if $(ZCL_HOST_WINDOWS),-lws2_32 -l:libwinpthread.a,-pthread)
ZCL_SUB_LIBS_sha3 = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_slhdsa = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_factoryproof =
ZCL_SUB_LIBS_fdt =
ZCL_SUB_LIBS_astro =
ZCL_SUB_LIBS_codec =
ZCL_SUB_LIBS_support = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_rvemu = $(if $(ZCL_HOST_WINDOWS),-l:libwinpthread.a)
ZCL_SUB_LIBS_rvplat =
ZCL_SUB_LIBS_crc32c =
# Software table only. The hardware path pulls pthread and CPU intrinsics.
# ZCL_SUB_BUILD_CFLAGS_<sub> is what the compile line and the build-id digest
# both expand, so a flag that changes code cannot stay out of the digest.
# MinGW resolves external symbols before discarding dead PE sections. Drop
# the unused swarm hook in the shared boot budget before that link step.
ZCL_SUB_CFLAGS_gamelink = -DZCL_SUB_NETBASE_STUB $(if $(ZCL_HOST_WINDOWS),-flto)
ifneq ($(and $(ZCL_HOST_WINDOWS),$(filter cc cc.exe gcc gcc.exe gcc-% %-gcc %-gcc.exe,$(notdir $(ZCL_CC_PROGRAM)))),)
# GCC randomizes LTO section names. Use the same relative source seed as
# the node, including when the subsystem-only parse ends before its rules.
# The build-id recipe has no translation unit. Bind the seed template there.
ZCL_SUB_GAMELINK_SEED = $(or $(ZCL_TU_RANDOM_SEED),-frandom-seed=$<)
ZCL_SUB_CFLAGS_gamelink += $(if $(filter %.c,$<),$(ZCL_SUB_GAMELINK_SEED),$(subst $<,@UNIT@,$(ZCL_SUB_GAMELINK_SEED)))
endif
ZCL_SUB_CFLAGS_crc32c := -DZCL_CRC32C_PORTABLE_ONLY
ZCL_SUB_COMMA := ,
ZCL_SUB_LDFLAGS = $(if $(filter Darwin,$(ZCL_HOST_OS)),-Wl$(ZCL_SUB_COMMA)-dead_strip,-Wl$(ZCL_SUB_COMMA)--gc-sections)
ifneq ($(ZCL_HOST_WINDOWS),)
ZCL_SUB_LDFLAGS += -Wl,--no-insert-timestamp
endif
ZCL_SUB_EXEEXT = $(if $(ZCL_HOST_WINDOWS),.exe)

.PHONY: t-sub t-sub-list
t-sub-list:
	@$(foreach sub,$(ZCL_SUBSYSTEMS),printf '%s\n' '$(sub): $(ZCL_SUB_GROUPS_$(sub))';)

ifneq ($(filter t-sub t-sub-vmmr,$(MAKECMDGOALS)),)
ZCL_SUB_SELECTED := $(strip $(SUB))
ifeq ($(ZCL_SUB_SELECTED),)
$(error t-sub requires SUB=<name>; use make t-sub-list)
endif
ifneq ($(words $(ZCL_SUB_SELECTED)),1)
$(error t-sub requires a single subsystem; use make t-sub-list)
endif
ifneq ($(ZCL_SUB_SELECTED),all)
ifeq ($(filter $(ZCL_SUBSYSTEMS),$(ZCL_SUB_SELECTED)),)
$(error unknown t-sub subsystem '$(SUB)'; use make t-sub-list)
endif
t-sub: private export ZCL_SUB_TEST_ONLY := $(ONLY)
t-sub: $(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT) $(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED).inputs.txt
	@"$(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT)" "$$ZCL_SUB_TEST_ONLY"
endif
endif

ZCL_SUB_OBJ_FLAGS := -ffunction-sections -fdata-sections -MMD -MP

define zcl_sub_write_build_id
set -eu; \
  compiler=$$(command -v $(call zcl_sub_quote,$(ZCL_CC_PROGRAM))); \
  version=$$($(CC) --version); \
  digest=$$(printf '%s\0' "$$compiler" "$$version" \
    $(call zcl_sub_quote,$(CC) $(ZCL_SUB_OBJ_FLAGS) $(ZCL_SUB_LDFLAGS) $(1)) | $(ZCL_SUB_HASH)); \
  digest=$${digest%% *}; \
  if [ ! -f "$@" ] || [ "$$(cat "$@")" != "$$digest" ]; then \
    mkdir -p "$(@D)"; \
    tmp=$$(mktemp "$@.XXXXXX"); \
    trap 'rm -f "$$tmp"' EXIT; \
    printf '%s\n' "$$digest" > "$$tmp"; \
    mv -f "$$tmp" "$@"; \
  fi
endef

define zcl_sub_rules
ZCL_SUB_OBJS_$(1) := $$(sort $$(patsubst %.c,$(BUILD_DIR)/sub-obj/$(1)/%.o, \
	$$(ZCL_SUB_SRCS_$(1)) tests/harness/src/test_sub_main.c \
	$$(if $$(ZCL_SUB_TEST_SRCS_$(1)),$$(ZCL_SUB_TEST_SRCS_$(1)), \
		$$(addprefix tests/harness/src/,$$(addsuffix .c,$$(ZCL_SUB_GROUPS_$(1)))))))

-include $$(ZCL_SUB_OBJS_$(1):.o=.d)

ZCL_SUB_MAIN_FLAGS_$(1) := \
	'-DZCL_SUB_NAME="$(1)"' '-DZCL_SUB_TESTS=$(foreach group,$(ZCL_SUB_GROUPS_$(1)),ZCL_SUB_GROUP($(group)))'
# strip drops the gap when ZCL_SUB_CFLAGS_<sub> is empty, so other digests stay put.
ZCL_SUB_BUILD_CFLAGS_$(1) = $$(strip $$(ZCL_SUB_CFLAGS) $$(ZCL_SUB_CFLAGS_$(1)))

$(BUILD_DIR)/sub-obj/$(1)/build-id: zcl-sub-check-build-id
	@$$(call zcl_sub_write_build_id,$$(ZCL_SUB_BUILD_CFLAGS_$(1)) $$(ZCL_SUB_INCLUDES) \
		$$(ZCL_SUB_INCLUDES_$(1)) $$(ZCL_SUB_MAIN_FLAGS_$(1)) $$(ZCL_SUB_LIBS_$(1)))

$(BUILD_DIR)/sub-obj/$(1)/tests/harness/src/test_sub_main.o: private ZCL_SUB_MAIN_FLAGS := $$(ZCL_SUB_MAIN_FLAGS_$(1))

$(BUILD_DIR)/sub-obj/$(1)/%.o: %.c tools/dev/test_subsystems.mk Makefile $(BUILD_DIR)/sub-obj/$(1)/build-id
	@mkdir -p "$$(@D)"
	$$(CC) $$(ZCL_SUB_BUILD_CFLAGS_$(1)) $$(ZCL_SUB_INCLUDES) $$(ZCL_SUB_INCLUDES_$(1)) $$(ZCL_SUB_MAIN_FLAGS) \
		$$(ZCL_SUB_OBJ_FLAGS) -c "$$<" -o "$$@"

$(BIN_DIR)/test_sub_$(1)$(ZCL_SUB_EXEEXT): $$(ZCL_SUB_OBJS_$(1))
	@mkdir -p "$$(@D)"
	$$(CC) $$(ZCL_PLATFORM_CPPFLAGS) $$(ZCL_SUB_LDFLAGS) -o "$$@" $$^ $$(ZCL_SUB_LIBS_$(1))

# Objects plus optional ZCL_SUB_EXTRA_INPUTS_$(1), one sorted deduped list.
# The extra files and their directory are prerequisites, so adding or removing
# a fixture rewrites the manifest before the next verdict.
$(BIN_DIR)/test_sub_$(1).inputs.txt: $$(ZCL_SUB_OBJS_$(1)) $$(ZCL_SUB_EXTRA_INPUTS_$(1)) $$(sort $$(dir $$(ZCL_SUB_EXTRA_INPUTS_$(1))))
	@mkdir -p "$$(@D)"
	@printf '%s\n' $$(foreach p,$$(sort $$(ZCL_SUB_OBJS_$(1)) $$(ZCL_SUB_EXTRA_INPUTS_$(1))),$$(call zcl_sub_quote,$$(p))) > "$$@"
endef

# The signer is created on the first recorded pass under XDG_STATE_HOME.
# Keep it with the local history by default. Reuse the same signer on warm runs.
# The default nonce is fixed for reproducible single runs. Supply successive
# AUDIT_NONCE values for periodic auditing (one hit in every 32 per closure).
# ZCL_SUB_VMMR_STORE, ZCL_SUB_VMMR_NONCE, and ZCL_SUB_VMMR_FORCE_COLD are sweep
# aliases and apply only inside the SUB=all rule below.
VMMR_STORE ?= $(BUILD_DIR)/vmmr-sub
VMMR_SIGNER_HOME ?= $(abspath $(VMMR_STORE))/state
AUDIT_NONCE ?= 1
FORCE_COLD ?= 0
# 0 keeps the human verdict. 1 passes --json. Any other value exits 2.
SUB_JSON ?= 0
ZCL_SUB_VMMR_BIN = $(BIN_DIR)/sub-vmmr-run$(ZCL_SUB_EXEEXT)
ZCL_SUB_HASH = sha256sum
ifeq ($(ZCL_HOST_OS),Darwin)
ZCL_SUB_HASH = shasum -a 256
endif
zcl_sub_quote = '$(subst ','"'"',$(1))'

# $$tmpf is the captured verdict. 1 means the check passed.
# Byte length equals the NUL-stripped length, wc -l is 1, and the last byte is '\n'.
ZCL_SUB_VMMR_SHAPE = \
	if [ "$$(wc -c < "$$tmpf")" -eq "$$(tr -d '\000' < "$$tmpf" | wc -c)" ]; then nul_ok=1; else nul_ok=0; fi; \
	if [ "$$(wc -l < "$$tmpf")" -eq 1 ]; then line_ok=1; else line_ok=0; fi; \
	last=$$(tail -c 1 "$$tmpf"; printf x); \
	if [ "$$last" = "$$(printf '\nx')" ]; then nl_ok=1; else nl_ok=0; fi

# One-line awk programs. A multiline expand would break the recipe's quotes.
define ZCL_SUB_VMMR_AWK_JSON
BEGIN { kind = "failed" } \
NR == 1 { \
  n = split($$0, f, ","); \
  joined = f[1] "," f[2] "," f[3] "," f[4] "," f[5] "," f[6] "," f[7]; \
  if (n == 7 && $$0 == joined && \
      f[1] == "{\"schema\":\"zcl.sub_vmmr_verdict.v1\"" && \
      f[2] == ("\"sub\":\"" subname "\"") && \
      f[5] ~ /^"elapsed_us":(0|[1-9][0-9]*)$$/ && \
      f[6] ~ /^"inputs_hashed":(0|[1-9][0-9]*)$$/ && \
      f[7] ~ /^"closure":"[0-9a-f]+"}$$/ && length(f[7]) == 77) { \
    if (f[3] == "\"outcome\":\"SUB_RAN_PASSED_RECORDED\"" && f[4] == "\"child_exit\":0") \
      kind = "ran"; \
    else if (f[3] == "\"outcome\":\"SUB_SKIPPED_VERIFIED\"" && f[4] == "\"child_exit\":-1") \
      kind = "skipped"; \
    else if (f[3] == "\"outcome\":\"SUB_RAN_PASSED_AUDIT\"" && f[4] == "\"child_exit\":0") \
      kind = "audit"; \
  } \
} \
END { if (NR != 1) kind = "failed"; printf "%s\n", kind }
endef

define ZCL_SUB_VMMR_AWK_TEXT
BEGIN { kind = "failed" } \
NR == 1 { \
  n = split($$0, f, " "); \
  joined = f[1] " " f[2] " " f[3] " " f[4] " " f[5] " " f[6] " " f[7] " " f[8] " " f[9]; \
  if (n == 9 && $$0 == joined && \
      f[1] == "SUBSYSTEM" && f[2] == "VMMR" && f[3] == "VERDICT" && \
      f[4] == ("sub=" subname) && \
      f[7] ~ /^elapsed_us=[0-9]+$$/ && \
      f[8] ~ /^inputs_hashed=[0-9]+$$/ && \
      f[9] ~ /^closure=[0-9a-f]+$$/ && length(f[9]) == 72) { \
    if (f[5] == "outcome=SUB_RAN_PASSED_RECORDED" && f[6] == "child_exit=0") \
      kind = "ran"; \
    else if (f[5] == "outcome=SUB_SKIPPED_VERIFIED" && f[6] == "child_exit=-1") \
      kind = "skipped"; \
    else if (f[5] == "outcome=SUB_RAN_PASSED_AUDIT" && f[6] == "child_exit=0") \
      kind = "audit"; \
  } \
} \
END { if (NR != 1) kind = "failed"; printf "%s\n", kind }
endef

.PHONY: t-sub-vmmr zcl-sub-check-build-id
ifeq ($(ZCL_SUB_SELECTED),all)
# Sweep spellings. A command-line VMMR_STORE, AUDIT_NONCE, or FORCE_COLD still
# wins. Single-subsystem runs do not consult these aliases.
ifdef ZCL_SUB_VMMR_STORE
VMMR_STORE := $(ZCL_SUB_VMMR_STORE)
endif
ifdef ZCL_SUB_VMMR_NONCE
AUDIT_NONCE := $(ZCL_SUB_VMMR_NONCE)
endif
ifdef ZCL_SUB_VMMR_FORCE_COLD
FORCE_COLD := $(ZCL_SUB_VMMR_FORCE_COLD)
endif
# Prerequisites are the whole set, so -j builds every subsystem together.
# The recipe then runs ZCL_SUBSYSTEMS in list order and counts outcomes.
# A verdict is one line of nine single-space fields, checked with POSIX awk.
# Child stdout is a scratch file. $(...) would drop NULs and trailing newlines.
# The file must match its NUL-stripped byte length, wc -l must be 1, and the
# last byte must be '\n'. A shell glob star accepts elapsed_us=1junk, and {64}
# is not portable awk. closure= is 8 bytes plus 64 lowercase hex digits, so
# that field's length is 72.
# SUB_JSON=1 asks for one zcl.sub_vmmr_verdict.v1 line per subsystem. elapsed_us
# and inputs_hashed are JSON numbers (0, or a nonzero digit then digits), so
# 01 and 00 fail. "sub" equals the subsystem name, the outcome/child_exit pair
# is a pass, and the closure is 64 lowercase hex digits (field length 77;
# values contain no spaces or commas). SUB=all prints one zcl.sub_vmmr_all.v1
# summary line. A named SUB= uses the same checks and fails closed when the
# child exits 0 with a malformed, empty or NUL-tainted line.
t-sub: private export ZCL_SUB_TEST_ONLY := $(ONLY)
t-sub: $(foreach s,$(ZCL_SUBSYSTEMS),$(BIN_DIR)/test_sub_$(s)$(ZCL_SUB_EXEEXT))
	@set -euf; \
	  passed=0; failed=0; \
	  for sub in $(ZCL_SUBSYSTEMS); do \
	    if "$(BIN_DIR)/test_sub_$$sub$(ZCL_SUB_EXEEXT)" "$$ZCL_SUB_TEST_ONLY"; then \
	      passed=$$((passed + 1)); \
	    else \
	      failed=$$((failed + 1)); \
	    fi; \
	  done; \
	  printf '%s\n' "SUBSYSTEM RUN ALL total=$(words $(ZCL_SUBSYSTEMS)) passed=$$passed failed=$$failed"; \
	  [ "$$failed" -eq 0 ]

t-sub-vmmr: $(foreach s,$(ZCL_SUBSYSTEMS),$(BIN_DIR)/test_sub_$(s)$(ZCL_SUB_EXEEXT)) \
	$(foreach s,$(ZCL_SUBSYSTEMS),$(BIN_DIR)/test_sub_$(s).inputs.txt) \
	$(ZCL_SUB_VMMR_BIN)
	@set -euf; \
	  case $(call zcl_sub_quote,$(FORCE_COLD)) in \
	    0) cold= ;; \
	    1) cold=--force-cold ;; \
	    *) printf '%s\n' 'FORCE_COLD must be 0 or 1' >&2; exit 2 ;; \
	  esac; \
	  case $(call zcl_sub_quote,$(SUB_JSON)) in \
	    0) json= ;; \
	    1) json=--json ;; \
	    *) printf '%s\n' 'SUB_JSON must be 0 or 1' >&2; exit 2 ;; \
	  esac; \
	  policy=; \
	  if policy_line=$$($(ZCL_SUB_HASH) tools/dev/test_subsystems.mk); then \
	    policy=$${policy_line%% *}; \
	  fi; \
	  ran=0; skipped=0; audit=0; failed=0; \
	  tmpf=; \
	  trap 'rm -f "$$tmpf"' EXIT HUP INT TERM; \
	  for sub in $(ZCL_SUBSYSTEMS); do \
	    build_id=; \
	    id_file="$(BUILD_DIR)/sub-obj/$$sub/build-id"; \
	    if [ -r "$$id_file" ]; then \
	      IFS= read -r build_id < "$$id_file" || build_id=; \
	    fi; \
	    if [ -z "$$build_id" ] || [ -z "$$policy" ]; then \
	      printf '%s\n' "sub-vmmr: $$sub build-id or policy-id missing" >&2; \
	      failed=$$((failed + 1)); \
	      continue; \
	    fi; \
	    rc=0; \
	    tmpf=$$(mktemp "$${TMPDIR:-/tmp}/zcl-sub-vmmr.XXXXXX"); \
	    XDG_STATE_HOME=$(call zcl_sub_quote,$(abspath $(VMMR_SIGNER_HOME))) \
	      "$(ZCL_SUB_VMMR_BIN)" --root "$(CURDIR)" \
	      --store $(call zcl_sub_quote,$(abspath $(VMMR_STORE))) --sub "$$sub" \
	      --bin "$(BIN_DIR)/test_sub_$$sub$(ZCL_SUB_EXEEXT)" \
	      --manifest "$(BIN_DIR)/test_sub_$$sub.inputs.txt" \
	      --build-id "$$build_id" --policy-id "$$policy" \
	      --nonce $(call zcl_sub_quote,$(AUDIT_NONCE)) $$json $$cold > "$$tmpf" || rc=$$?; \
	    cat "$$tmpf"; \
	    $(ZCL_SUB_VMMR_SHAPE); \
	    if [ "$$nl_ok" -ne 1 ]; then printf '\n'; fi; \
	    if [ "$$rc" -ne 0 ]; then \
	      failed=$$((failed + 1)); \
	    elif [ "$$nul_ok" -ne 1 ] || [ "$$line_ok" -ne 1 ] || [ "$$nl_ok" -ne 1 ]; then \
	      failed=$$((failed + 1)); \
	    else \
	      if [ "$$json" = "--json" ]; then \
	        verdict_kind=$$(LC_ALL=C awk -v subname="$$sub" '$(ZCL_SUB_VMMR_AWK_JSON)' "$$tmpf"); \
	      else \
	        verdict_kind=$$(LC_ALL=C awk -v subname="$$sub" '$(ZCL_SUB_VMMR_AWK_TEXT)' "$$tmpf"); \
	      fi; \
	      case "$$verdict_kind" in \
	        ran) ran=$$((ran + 1)) ;; \
	        skipped) skipped=$$((skipped + 1)) ;; \
	        audit) audit=$$((audit + 1)) ;; \
	        *) failed=$$((failed + 1)) ;; \
	      esac; \
	    fi; \
	    rm -f "$$tmpf"; \
	    tmpf=; \
	  done; \
	  if [ "$$json" = "--json" ]; then \
	    printf '%s\n' "{\"schema\":\"zcl.sub_vmmr_all.v1\",\"total\":$(words $(ZCL_SUBSYSTEMS)),\"ran\":$$ran,\"skipped\":$$skipped,\"audit\":$$audit,\"failed\":$$failed}"; \
	  else \
	    printf '%s\n' "SUBSYSTEM VMMR ALL total=$(words $(ZCL_SUBSYSTEMS)) ran=$$ran skipped=$$skipped audit=$$audit failed=$$failed"; \
	  fi; \
	  [ "$$failed" -eq 0 ]
else
t-sub-vmmr: $(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT) \
	$(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED).inputs.txt $(ZCL_SUB_VMMR_BIN)
	@set -euf; \
	  case $(call zcl_sub_quote,$(FORCE_COLD)) in \
	    0) cold= ;; \
	    1) cold=--force-cold ;; \
	    *) printf '%s\n' 'FORCE_COLD must be 0 or 1' >&2; exit 2 ;; \
	  esac; \
	  case $(call zcl_sub_quote,$(SUB_JSON)) in \
	    0) json= ;; \
	    1) json=--json ;; \
	    *) printf '%s\n' 'SUB_JSON must be 0 or 1' >&2; exit 2 ;; \
	  esac; \
	  policy=$$($(ZCL_SUB_HASH) tools/dev/test_subsystems.mk); \
	  policy=$${policy%% *}; \
	  read -r build_id < "$(BUILD_DIR)/sub-obj/$(ZCL_SUB_SELECTED)/build-id"; \
	  rc=0; \
	  tmpf=; \
	  trap 'rm -f "$$tmpf"' EXIT HUP INT TERM; \
	  tmpf=$$(mktemp "$${TMPDIR:-/tmp}/zcl-sub-vmmr.XXXXXX"); \
	  sub='$(ZCL_SUB_SELECTED)'; \
	  XDG_STATE_HOME=$(call zcl_sub_quote,$(abspath $(VMMR_SIGNER_HOME))) \
	    "$(ZCL_SUB_VMMR_BIN)" --root "$(CURDIR)" \
	    --store $(call zcl_sub_quote,$(abspath $(VMMR_STORE))) --sub "$$sub" \
	    --bin "$(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED)$(ZCL_SUB_EXEEXT)" \
	    --manifest "$(BIN_DIR)/test_sub_$(ZCL_SUB_SELECTED).inputs.txt" \
	    --build-id "$$build_id" --policy-id "$$policy" \
	    --nonce $(call zcl_sub_quote,$(AUDIT_NONCE)) $$json $$cold > "$$tmpf" || rc=$$?; \
	  cat "$$tmpf"; \
	  $(ZCL_SUB_VMMR_SHAPE); \
	  if [ "$$nl_ok" -ne 1 ]; then printf '\n'; fi; \
	  if [ "$$rc" -ne 0 ]; then \
	    exit "$$rc"; \
	  fi; \
	  if [ "$$nul_ok" -ne 1 ] || [ "$$line_ok" -ne 1 ] || [ "$$nl_ok" -ne 1 ]; then \
	    exit 1; \
	  fi; \
	  if [ "$$json" = "--json" ]; then \
	    verdict_kind=$$(LC_ALL=C awk -v subname="$$sub" '$(ZCL_SUB_VMMR_AWK_JSON)' "$$tmpf"); \
	  else \
	    verdict_kind=$$(LC_ALL=C awk -v subname="$$sub" '$(ZCL_SUB_VMMR_AWK_TEXT)' "$$tmpf"); \
	  fi; \
	  case "$$verdict_kind" in \
	    ran|skipped|audit) ;; \
	    *) exit 1 ;; \
	  esac
endif

# Section GC retains the subsystem runner and its signing/CAS path while
# discarding the other proof, admission and node-facing entry points.
ZCL_SUB_VMMR_SRCS := tools/dev/sub_vmmr_run.c tools/dev/dev_proof_rootless_vmmr_skip.c
ifeq ($(ZCL_HOST_WINDOWS),)
ifneq ($(ZCL_HOST_OS),Darwin)
ZCL_SUB_VMMR_SRCS += $(addprefix tools/dev/,dev_proof_rootless_cache.c dev_proof_verdict_mmr.c \
	dev_proof_observation.c dev_proof_receipt.c dev_proof_signer.c) \
	$(addprefix contexts/commons/modules/vcs/src/,vcs_object.c zcode_observation_mmr.c signed_evidence.c) \
	$(ZCL_BOX_SIGNER_CRYPTO_SRCS) \
	$(addprefix platform/modules/platform/src/,clock.c directory_compat.c file_metadata.c os_proc.c positioned_file.c \
	private_directory.c private_file.c process_lock.c rng.c state_root.c) \
	$(addprefix platform/modules/base/src/,cleanse.c log_level.c safe_alloc.c) \
	platform/modules/sha3/src/sha3.c
endif
endif
ZCL_SUB_VMMR_INCLUDES := -Icontexts/commons/modules/vcs/include -Icore/modules/crypto/include \
	$(addprefix -Iplatform/modules/,$(addsuffix /include,sha3 support codec slhdsa))
ZCL_SUB_VMMR_OBJS := $(patsubst %.c,$(BUILD_DIR)/sub-vmmr-obj/%.o,$(ZCL_SUB_VMMR_SRCS))
ZCL_SUB_VMMR_CFLAGS = $(filter-out -O2 -DZCL_TESTING,$(ZCL_SUB_CFLAGS)) -O1 -D_DEFAULT_SOURCE \
	-DZCL_SUB_VMMR_STANDALONE $(ZCL_SUB_INCLUDES) $(ZCL_SUB_VMMR_INCLUDES)

-include $(ZCL_SUB_VMMR_OBJS:.o=.d)

$(BUILD_DIR)/sub-vmmr-obj/build-id: zcl-sub-check-build-id
	@$(call zcl_sub_write_build_id,$(ZCL_SUB_VMMR_CFLAGS) $(ZCL_PLATFORM_CPPFLAGS))

$(BUILD_DIR)/sub-vmmr-obj/%.o: %.c tools/dev/test_subsystems.mk Makefile $(BUILD_DIR)/sub-vmmr-obj/build-id
	@mkdir -p "$(@D)"
	$(CC) $(ZCL_SUB_VMMR_CFLAGS) $(ZCL_SUB_OBJ_FLAGS) -c "$<" -o "$@"

$(ZCL_SUB_VMMR_BIN): $(ZCL_SUB_VMMR_OBJS)
	@mkdir -p "$(@D)"
	$(CC) $(ZCL_PLATFORM_CPPFLAGS) $(ZCL_SUB_LDFLAGS) -o "$@" $^

$(foreach sub,$(ZCL_SUBSYSTEMS),$(eval $(call zcl_sub_rules,$(sub))))
