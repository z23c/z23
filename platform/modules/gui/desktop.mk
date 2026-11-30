# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# Include from an app-owned makefile, invoked at the checkout root.
# Set APP, APP_SRCS and optionally APP_CPPFLAGS. APP_OUT isolates artifacts.
.DEFAULT_GOAL := app
ZCL_HOST_OS ?= $(shell uname -s)
ZCL_HOST_WINDOWS ?= $(filter MINGW% MSYS% CYGWIN% Windows_NT,$(ZCL_HOST_OS))
include platform/modules/gui/gui.mk
APP_OUT ?= build/desktop/$(APP)/$(ZCL_HOST_OS)
desktop_detect_c_std = $(shell printf 'int main(void){return 0;}' | $(CC) -std=c23 -x c -fsyntax-only - >/dev/null 2>&1 && echo c23 || echo c2x)
# Resolve this fallback on the first compile. A no-change build never probes CC.
desktop_c_std_fallback = $(eval ZCL_C_STD := $(desktop_detect_c_std))$(value ZCL_C_STD)
ZCL_C_STD ?= $(desktop_c_std_fallback)
# Identify the lazy default without expanding it: no-op builds must not probe CC.
desktop_c_std_key = $(if $(filter $$(desktop_c_std_fallback),$(value ZCL_C_STD)),auto,$(ZCL_C_STD))
desktop_sources := $(GUI_SRCS) $(GUI_DEP_SRCS)
desktop_objects := $(addprefix $(APP_OUT)/obj/,$(desktop_sources:.c=.o))
app_objects := $(addprefix $(APP_OUT)/obj/,$(APP_SRCS:.c=.o))
desktop_includes := $(addsuffix /include,$(addprefix -Iplatform/modules/,gui base json util sha3 platform))
ifneq ($(filter $(GUI_DIR)/src/window_x11.c,$(GUI_SRCS)),)
desktop_includes += -isystem vendor/x11/include
endif
desktop_defines := -D_POSIX_C_SOURCE=200809L
desktop_libs := -lm -lpthread -ldl
desktop_image := $(APP_OUT)/$(APP)
ifneq ($(ZCL_HOST_WINDOWS),)
desktop_defines := -D_WIN32_WINNT=0x0A00 -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN
desktop_libs := -static -lgdi32 -luser32 -lshell32 -lws2_32 -lpthread
desktop_image := $(desktop_image).exe
else ifeq ($(ZCL_HOST_OS),Darwin)
desktop_defines += -D_DARWIN_C_SOURCE
endif

.PHONY: app
app: $(desktop_image)

$(desktop_image): $(app_objects) $(APP_OUT)/libz23gui.a $(APP_OUT)/link-inputs
	$(CC) $(LDFLAGS) $(filter-out $(APP_OUT)/link-inputs,$^) $(desktop_libs) $(LDLIBS) -o $@

# Link only the modules the application references, including transitive dependencies.
$(APP_OUT)/libz23gui.a: $(desktop_objects) $(APP_OUT)/gui-sources.list
	$(RM) $@.tmp
	$(AR) rcs $@.tmp $(desktop_objects)
	mv $@.tmp $@

# Removing a source must evict its member; a changed archiver must rebuild it.
desktop_quote = '$(subst ','"'"',$(1))'
.PHONY: check-gui-sources
$(APP_OUT)/gui-sources.list: check-gui-sources
	@mkdir -p $(dir $@)
	@printf '%s\0' $(call desktop_quote,$(AR)) $(call desktop_quote,$(desktop_sources)) >$@.tmp
	@if cmp -s $@.tmp $@; then $(RM) $@.tmp; else mv $@.tmp $@; fi

# These files change only when effective inputs change. Quote each value as one
# shell argument; NUL separates fields even when flags contain newlines.
.PHONY: check-desktop-inputs
$(APP_OUT)/compile-inputs: check-desktop-inputs
	@mkdir -p $(dir $@)
	@printf '%s\0' $(call desktop_quote,$(CC)) $(call desktop_quote,$(desktop_c_std_key)) $(call desktop_quote,$(CPPFLAGS)) $(call desktop_quote,$(desktop_defines)) $(call desktop_quote,$(desktop_includes)) $(call desktop_quote,$(APP_CPPFLAGS)) $(call desktop_quote,$(CFLAGS)) >$@.tmp
	@if cmp -s $@.tmp $@; then $(RM) $@.tmp; else mv $@.tmp $@; fi

$(APP_OUT)/link-inputs: check-desktop-inputs
	@mkdir -p $(dir $@)
	@printf '%s\0' $(call desktop_quote,$(CC)) $(call desktop_quote,$(LDFLAGS)) $(call desktop_quote,$(desktop_libs)) $(call desktop_quote,$(LDLIBS)) $(call desktop_quote,$(app_objects)) >$@.tmp
	@if cmp -s $@.tmp $@; then $(RM) $@.tmp; else mv $@.tmp $@; fi

$(APP_OUT)/obj/%.o: %.c $(MAKEFILE_LIST) $(APP_OUT)/compile-inputs
	@mkdir -p $(dir $@)
	$(CC) -std=$(ZCL_C_STD) $(CPPFLAGS) $(desktop_defines) $(desktop_includes) $(APP_CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

-include $(desktop_objects:.o=.d) $(app_objects:.o=.d)
