# Copyright 2026 Rhett Creighton - Apache License 2.0
# Standalone Windows acceptance compilation and cross-linking.
override ZCL_WINDOWS_RULES_FILE := platform/modules/platform/tests/windows_acceptance_rules.mk
ZCL_WINDOWS_ACCEPTANCE_WARN_FORMAT_TRUNCATION = $(if \
	$(findstring clang,$(ZCL_WINDOWS_ACCEPTANCE_CC)),,-Wno-format-truncation)
ZCL_WINDOWS_ACCEPTANCE_REPRO_CFLAGS := -ffile-prefix-map=$(CURDIR)=$(or $(ZCL_REPRO_ROOT),/zclassic23)$(if \
	$(findstring clang,$(ZCL_WINDOWS_ACCEPTANCE_CC)),, -gno-record-gcc-switches)
# Enable zcc's opt-in portable cache key (root-mapped depfiles + allowlisted
# compiler env) when the compile cache is wired, unless the caller explicitly
# opted out with ZCC_PORTABLE_ENV=0. zcc still enforces stock-driver and
# non-script checks internally.
ZCL_WINDOWS_ACCEPTANCE_ZCC := $(if $(ZCL_CCACHE_BIN),$(if \
	$(filter 0,$(ZCC_PORTABLE_ENV)),,ZCC_PORTABLE_ENV=1 )$(ZCL_CCACHE_BIN))
# An acceptance program that reaches real sqlite3 needs a mingw archive, and
# vendor/lib cannot supply one: that tree holds exactly one slot per archive
# with no target segment, so a mingw libsqlite3.a there would overwrite the
# host build the node itself links against. Build a private copy under the
# acceptance dir from the same vendored amalgamation, so this gate depends on
# nothing being installed on the host. Warnings are off and optimization is -O0
# for this vendored third-party amalgamation only -- the archive is not linked
# into the production node, and the strict -O2 -Wall -Wextra -Werror flags below
# still apply to every first-party file we wrote. The compile goes through the
# compile cache when one is wired (empty under ZCL_USE_CCACHE=0, so it is then
# direct); the cache keys on the compiler identity and the exact flags.
ZCL_WINDOWS_ACCEPTANCE_STAMP := $(ZCL_WINDOWS_ACCEPTANCE_DIR)/.mingw-id
# check-windows-acceptance writes .mingw-id in C when compiler metadata
# changes; this fallback keeps direct `make windows-acceptance-compile` and
# `make -n` plans self-contained when the stamp does not exist yet.
$(ZCL_WINDOWS_ACCEPTANCE_STAMP):
	@mkdir -p $(@D)
	@: > $@
$(ZCL_WINDOWS_ACCEPTANCE_SQLITE): vendor/sqlite3.c $(ZCL_WINDOWS_RULES_FILE) \
		$(ZCL_WINDOWS_ACCEPTANCE_STAMP)
	@mkdir -p $(@D)
	$(ZCL_WINDOWS_ACCEPTANCE_ZCC) $(ZCL_WINDOWS_ACCEPTANCE_CC) -std=c2x -O0 -w \
		$(ZCL_WINDOWS_ACCEPTANCE_REPRO_CFLAGS) $(ZCL_WINDOWS_API_FLOOR) \
		-DWIN32_LEAN_AND_MEAN -DSQLITE_OMIT_LOAD_EXTENSION \
		-DSQLITE_THREADSAFE=1 -c vendor/sqlite3.c -o $(@D)/sqlite3.o
	$(ZCL_WINDOWS_ACCEPTANCE_AR) rcs $@ $(@D)/sqlite3.o
ZCL_WINDOWS_ACCEPTANCE_COMPILE_FLAGS := -std=c2x -O2 -Wall -Wextra -Werror \
	-pedantic $(ZCL_WINDOWS_ACCEPTANCE_REPRO_CFLAGS) \
	-D_POSIX_C_SOURCE=200809L $(ZCL_WINDOWS_API_FLOOR) \
	-DWIN32_LEAN_AND_MEAN -D__USE_MINGW_ANSI_STDIO=1 \
	$(APP_INCLUDES) $(REDUCER_INCLUDES) $(CONFIG_INCLUDES) $(LIB_INCLUDES) $(CORE_INCLUDES) \
	$(PORTS_INCLUDES) $(DOMAIN_INCLUDES) $(APPLICATION_INCLUDES) \
	$(ADAPTERS_INCLUDES) -Ivendor/include
ZCL_WINDOWS_ACCEPTANCE_FLAGS := $(ZCL_WINDOWS_ACCEPTANCE_COMPILE_FLAGS) -static
ZCL_WINDOWS_ACCEPTANCE_BINS := $(addprefix \
	$(ZCL_WINDOWS_ACCEPTANCE_DIR)/,$(addsuffix .exe,$(ZCL_WINDOWS_ACCEPTANCE_TESTS)))
ZCL_WINDOWS_ACCEPTANCE_COUNT := $(words $(ZCL_WINDOWS_ACCEPTANCE_TESTS))

ZCL_WINDOWS_ACCEPTANCE_CATALOG := platform/modules/platform/tests/windows_acceptance.mk
# Preserve whitespace in quoted or escaped arguments. A lone joined -I already
# in the common search path is redundant. Other options retain their order.
ZCL_WINDOWS_ACCEPTANCE_NORMALIZE_FLAGS = $(if $(or $(findstring ",$(1)),\
	$(findstring ',$(1)),$(findstring \,$(1))),$(1),$(strip $(1)))
ZCL_WINDOWS_ACCEPTANCE_BASE_INCLUDES := $(if $(filter -I-,$(ZCL_WINDOWS_ACCEPTANCE_COMPILE_FLAGS)),,\
	$(filter -I%,$(ZCL_WINDOWS_ACCEPTANCE_COMPILE_FLAGS)))
ZCL_WINDOWS_ACCEPTANCE_EXTRA_FLAGS = $(if $(filter 1,$(words $(1))),\
	$(filter-out $(subst %,\%,$(ZCL_WINDOWS_ACCEPTANCE_BASE_INCLUDES)),$(1)),$(1))
$(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(eval ZCL_WINDOWS_ACCEPTANCE_$(test)_EXTRA_FLAGS := $$(call ZCL_WINDOWS_ACCEPTANCE_EXTRA_FLAGS,\
		$$(call ZCL_WINDOWS_ACCEPTANCE_NORMALIZE_FLAGS,$$(ZCL_WINDOWS_ACCEPTANCE_$(test)_FLAGS)))))

# Use the first matching catalog row as the profile name, even for a row-only build.
ZCL_WINDOWS_ACCEPTANCE_FLAGS_EQUAL = $(and $(findstring $(1),$(2)),$(findstring $(2),$(1)))
ZCL_WINDOWS_ACCEPTANCE_PROFILE = $(if $(strip $(1)),profile-$(firstword $(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(if $(call ZCL_WINDOWS_ACCEPTANCE_FLAGS_EQUAL,$(1),$(ZCL_WINDOWS_ACCEPTANCE_$(test)_EXTRA_FLAGS)),$(test)))),default)
$(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(eval ZCL_WINDOWS_ACCEPTANCE_$(test)_PROFILE := $(call ZCL_WINDOWS_ACCEPTANCE_PROFILE,$(ZCL_WINDOWS_ACCEPTANCE_$(test)_EXTRA_FLAGS))))
ZCL_WINDOWS_ACCEPTANCE_PROFILES := $(sort $(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(ZCL_WINDOWS_ACCEPTANCE_$(test)_PROFILE)))
ZCL_WINDOWS_ACCEPTANCE_OBJ_DIR = $(ZCL_WINDOWS_ACCEPTANCE_DIR)/obj/$(1)
ZCL_WINDOWS_ACCEPTANCE_ROW_OBJS = $(addprefix $(call ZCL_WINDOWS_ACCEPTANCE_OBJ_DIR,$(ZCL_WINDOWS_ACCEPTANCE_$(1)_PROFILE))/,\
	$(ZCL_WINDOWS_ACCEPTANCE_$(1)_SOURCES:.c=.o))
ZCL_WINDOWS_ACCEPTANCE_PROFILE_OBJS = $(sort $(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(if $(filter $(1),$(ZCL_WINDOWS_ACCEPTANCE_$(test)_PROFILE)),$(call ZCL_WINDOWS_ACCEPTANCE_ROW_OBJS,$(test)))))

# Keep the depfile target in Make's path spelling for absolute MSYS2 paths.
define ZCL_WINDOWS_ACCEPTANCE_COMPILE_RULE
$(2): $(1)/%.o: %.c $(ZCL_WINDOWS_ACCEPTANCE_CATALOG) Makefile $(ZCL_WINDOWS_RULES_FILE) \
		$(ZCL_WINDOWS_ACCEPTANCE_STAMP)
	@mkdir -p $$(@D)
	$$(ZCL_WINDOWS_ACCEPTANCE_ZCC) $$(ZCL_WINDOWS_ACCEPTANCE_CC) $$(ZCL_WINDOWS_ACCEPTANCE_COMPILE_FLAGS) $(3) \
		-MT$$@ -MMD -MP -MF $$(@:.o=.d) -c $$< -o $$@
$(if $(filter $(1)/platform/modules/util/src/spawn_binary.o,$(2)),\
	$(1)/platform/modules/util/src/spawn_binary.o: $$(SPAWN_BINARY_HEADERS))
endef
$(foreach profile,$(ZCL_WINDOWS_ACCEPTANCE_PROFILES),\
	$(eval $(call ZCL_WINDOWS_ACCEPTANCE_COMPILE_RULE,$(call ZCL_WINDOWS_ACCEPTANCE_OBJ_DIR,$(profile)),\
		$(call ZCL_WINDOWS_ACCEPTANCE_PROFILE_OBJS,$(profile)),\
		$(ZCL_WINDOWS_ACCEPTANCE_$(patsubst profile-%,%,$(filter profile-%,$(profile)))_EXTRA_FLAGS))))

# -municode also selects the MinGW startup code for the headless runner's wmain.
# Shared objects accumulate normal prerequisites from every row that uses them.
define ZCL_WINDOWS_ACCEPTANCE_RULE
$(if $(filter-out %.a,$(ZCL_WINDOWS_ACCEPTANCE_$(1)_LIBDEPS)),\
	$(sort $(2)): $(filter-out %.a,$(ZCL_WINDOWS_ACCEPTANCE_$(1)_LIBDEPS)))
$(ZCL_WINDOWS_ACCEPTANCE_DIR)/$(1).exe: $(2) \
	$(ZCL_WINDOWS_ACCEPTANCE_CATALOG) $(ZCL_WINDOWS_RULES_FILE) $(ZCL_WINDOWS_ACCEPTANCE_$(1)_LIBDEPS)
	@mkdir -p $$(@D)
	$$(ZCL_WINDOWS_ACCEPTANCE_CC) -static -Wl,--no-insert-timestamp \
		$(if $(filter -flto%,$(ZCL_WINDOWS_ACCEPTANCE_$(1)_FLAGS)),-O2 -Wall -Wextra -Werror) \
		$(filter -flto% -municode,$(ZCL_WINDOWS_ACCEPTANCE_$(1)_FLAGS)) \
		$(2) $(ZCL_WINDOWS_ACCEPTANCE_$(1)_LIBS) -o $$@
endef
$(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS), \
	$(eval $(call ZCL_WINDOWS_ACCEPTANCE_RULE,$(test),$(call ZCL_WINDOWS_ACCEPTANCE_ROW_OBJS,$(test)))))
ZCL_WINDOWS_ACCEPTANCE_DEPS := $(sort $(foreach test,$(ZCL_WINDOWS_ACCEPTANCE_TESTS),\
	$(patsubst %.o,%.d,$(call ZCL_WINDOWS_ACCEPTANCE_ROW_OBJS,$(test)))))
-include $(wildcard $(ZCL_WINDOWS_ACCEPTANCE_DEPS))

.PHONY: windows-acceptance-compile windows-acceptance-fixtures windows-acceptance windows-acceptance-wine
windows-acceptance-compile: $(ZCL_WINDOWS_ACCEPTANCE_BINS)
	@if test '$(ZCL_WINDOWS_ACCEPTANCE_COUNT)' -lt 1; then \
		printf '%s\n' 'windows-acceptance: FAIL: catalog selected zero programs' >&2; \
		exit 2; \
	fi
	@if test '$(ZCL_WINDOWS_ACCEPTANCE_COUNT)' -ne \
		'$(words $(sort $(ZCL_WINDOWS_ACCEPTANCE_TESTS)))'; then \
		printf '%s\n' 'windows-acceptance: FAIL: duplicate catalog program id' >&2; \
		exit 2; \
	fi
	@for executable in $(ZCL_WINDOWS_ACCEPTANCE_BINS); do \
		test -s "$$executable" || { \
			printf '%s\n' "windows-acceptance: FAIL: missing/empty $$executable" >&2; \
			exit 2; \
		}; \
	done
	@printf '%s\n' 'windows-acceptance: strict C23 cross-link PASS ($(ZCL_WINDOWS_ACCEPTANCE_COUNT) programs)'
