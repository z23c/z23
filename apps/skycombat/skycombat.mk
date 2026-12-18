# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# Shared playable Skycombat recipe for repository and self-contained copies.
# Defaults apply only when the enclosing build has not supplied its policy.
SKYCOMBAT_RECIPE := $(lastword $(MAKEFILE_LIST))
SKYCOMBAT_MAKE_INPUTS := $(patsubst ./%,%,$(or $(SKYCOMBAT_ENTRY_MAKEFILE),Makefile) $(SKYCOMBAT_RECIPE))
# An empty goal list means the default build, not a query. A mixed invocation
# must still load header dependencies for every build target it requests.
override SKYCOMBAT_QUERY_ONLY := $(if $(strip $(MAKECMDGOALS)),$(if $(filter-out print-game-closure print-app-closure,$(MAKECMDGOALS)),,1),)
ZCL_HOST_OS ?= $(shell uname -s)
ZCL_REPRO_ROOT ?= /zclassic23
ZCL_CC_DRIVER ?= $(notdir $(lastword $(CC)))
ZCL_CC_IS_CLANG ?= $(if $(findstring clang,$(ZCL_CC_DRIVER)),1,)
BUILD_DIR ?= build
BIN_DIR ?= $(BUILD_DIR)/bin
SKYCOMBAT_IMAGE ?= $(BIN_DIR)/z23-skycombat

ifeq ($(ZCL_HOST_OS),Darwin)
ifeq ($(origin CC),default)
CC := clang
endif
ifeq ($(origin SDKROOT),undefined)
SDKROOT := $(shell /usr/bin/xcrun --sdk macosx --show-sdk-path 2>/dev/null)
endif
ifeq ($(strip $(SDKROOT)),)
$(error Darwin SDK unavailable: set SDKROOT to an installed macOS SDK or configure xcrun)
endif
ifneq ($(shell test -r '$(subst ','"'"',$(SDKROOT))/usr/include/assert.h' && printf yes),yes)
$(error Darwin SDK unavailable: SDKROOT must name an installed macOS SDK with usr/include/assert.h)
endif
export SDKROOT
REPRO_CFLAGS ?= -ffile-prefix-map=$(CURDIR)=$(ZCL_REPRO_ROOT)
ZCL_MACOS_DEPLOYMENT_TARGET ?= 14.0
export MACOSX_DEPLOYMENT_TARGET := $(ZCL_MACOS_DEPLOYMENT_TARGET)
ZCL_PLATFORM_CPPFLAGS ?= -mmacosx-version-min=$(ZCL_MACOS_DEPLOYMENT_TARGET) \
	-DZCL_MACOS_DEPLOYMENT_TARGET=\"$(ZCL_MACOS_DEPLOYMENT_TARGET)\" \
	-D_DARWIN_C_SOURCE -Dst_atim=st_atimespec -Dst_mtim=st_mtimespec \
	-Dst_ctim=st_ctimespec -fblocks
else
REPRO_CFLAGS ?= -ffile-prefix-map=$(CURDIR)=$(ZCL_REPRO_ROOT) -gno-record-gcc-switches
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
ZCL_PLATFORM_CPPFLAGS ?= -D_WIN32_WINNT=0x0A00 \
	-DWIN32_LEAN_AND_MEAN -D__USE_MINGW_ANSI_STDIO=1 -DSECP256K1_STATIC
else
ZCL_PLATFORM_CPPFLAGS ?=
endif
endif

# The root build supplies its selected dialect. A standalone copy asks its
# actual compiler without creating an object, including during closure query.
ifeq ($(origin ZCL_C_STD),undefined)
SKYCOMBAT_PROBE_ENV := $(if $(filter Darwin,$(ZCL_HOST_OS)),SDKROOT='$(subst ','"'"',$(SDKROOT))',)
ZCL_C_STD := $(shell printf 'int main(void){return 0;}' | $(SKYCOMBAT_PROBE_ENV) $(CC) -std=c23 -fsyntax-only -x c - >/dev/null 2>&1 && printf c23 || printf c2x)
endif

ifneq ($(strip $(filter Darwin,$(ZCL_HOST_OS)) $(ZCL_CC_IS_CLANG)),)
ZCL_WARN_EXTRA_GATES ?= -Wundef -Wstrict-prototypes -Wdouble-promotion \
	-Wshift-overflow -Walloca -Wvla
ZCL_WARN_STRINGOP_OVERFLOW ?=
else
ZCL_WARN_EXTRA_GATES ?= -Wundef -Wstrict-prototypes -Wdouble-promotion \
	-Wduplicated-cond -Wduplicated-branches -Wshift-overflow=2 \
	-Wattribute-alias=2 -Walloca -Wvla -Wtrampolines \
	-Wflex-array-member-not-at-end
# suppression-ok: preserve the maintained root Makefile's GCC warning policy in standalone copies; this extraction adds no suppressed diagnostic class
ZCL_WARN_STRINGOP_OVERFLOW ?= -Wno-stringop-overflow
endif

SKYCOMBAT_DIR ?= apps/skycombat
Z23RAYLIB_DIR := vendor/raylib
SKYCOMBAT_OBJ_DIR := $(BUILD_DIR)/skycombat
Z23RAYLIB_OBJ_DIR := $(BUILD_DIR)/raylib
Z23RAYLIB_LIB := $(BUILD_DIR)/lib/libz23raylib.a

# The header closure RGFW and rlgl reach for on each host. `make game` and
# `make game-check` probe these and refuse by name rather than letting the
# compiler produce a wall of errors about a missing -dev package.
ifeq ($(ZCL_HOST_OS),Darwin)
SKYCOMBAT_PLATFORM_HEADERS :=
SKYCOMBAT_HOST_LIBS := -framework Cocoa -framework IOKit -framework OpenGL \
	-framework CoreVideo -framework CoreFoundation -lm
else ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
SKYCOMBAT_PLATFORM_HEADERS :=
# Carry the MinGW runtime in the game image when sharing it with another PC.
SKYCOMBAT_HOST_LIBS := -static -Wl,--no-insert-timestamp -lgdi32 -lopengl32 -lwinmm -lshell32 -lws2_32 -lm
else
# Linux needs no system -dev package. RGFW_USE_XDL makes RGFW load X11, GLX
# and Xrandr at run time through XDL (dlopen); RGFW itself dlopens Xcursor,
# Xi and Xext. The compile-time header closure is vendored and pinned under
# vendor/x11, so the only link-time library beyond libc is -ldl.
SKYCOMBAT_PLATFORM_HEADERS :=
SKYCOMBAT_PLATFORM_CPPFLAGS := -DRGFW_USE_XDL -Ivendor/x11/include -Ivendor/xdl
SKYCOMBAT_HOST_LIBS := -lm -lpthread -ldl
endif

# Every SUPPORT_* knob raylib's config.h guards with #ifndef, set from here so
# the vendored config.h is never edited. Off: all audio, every model file
# format (cgltf/tinyobj/vox/m3d), every image file format (stb_image/qoi/pep),
# font file loading, image export, screen capture, mesh generation and the
# deflate codec. On: the five renderer modules, the default font, the camera
# and gesture systems and GenImage* -- exactly what the game calls.
Z23RAYLIB_CPPFLAGS := -DPLATFORM_DESKTOP_RGFW -DGRAPHICS_API_OPENGL_33 \
	-DSUPPORT_MODULE_RSHAPES=1 -DSUPPORT_MODULE_RTEXT=1 \
	-DSUPPORT_MODULE_RTEXTURES=1 -DSUPPORT_MODULE_RMODELS=1 \
	-DSUPPORT_MODULE_RAUDIO=0 \
	-DSUPPORT_FILEFORMAT_PNG=0 -DSUPPORT_FILEFORMAT_BMP=0 \
	-DSUPPORT_FILEFORMAT_TGA=0 -DSUPPORT_FILEFORMAT_JPG=0 \
	-DSUPPORT_FILEFORMAT_GIF=0 -DSUPPORT_FILEFORMAT_QOI=0 \
	-DSUPPORT_FILEFORMAT_PEP=0 -DSUPPORT_FILEFORMAT_PSD=0 \
	-DSUPPORT_FILEFORMAT_DDS=0 -DSUPPORT_FILEFORMAT_HDR=0 \
	-DSUPPORT_FILEFORMAT_PIC=0 -DSUPPORT_FILEFORMAT_PNM=0 \
	-DSUPPORT_FILEFORMAT_KTX=0 -DSUPPORT_FILEFORMAT_ASTC=0 \
	-DSUPPORT_FILEFORMAT_PKM=0 -DSUPPORT_FILEFORMAT_PVR=0 \
	-DSUPPORT_FILEFORMAT_TTF=0 -DSUPPORT_FILEFORMAT_FNT=0 \
	-DSUPPORT_FILEFORMAT_BDF=0 \
	-DSUPPORT_FILEFORMAT_OBJ=0 -DSUPPORT_FILEFORMAT_MTL=0 \
	-DSUPPORT_FILEFORMAT_IQM=0 -DSUPPORT_FILEFORMAT_GLTF=0 \
	-DSUPPORT_FILEFORMAT_VOX=0 -DSUPPORT_FILEFORMAT_M3D=0 \
	-DSUPPORT_IMAGE_EXPORT=0 -DSUPPORT_SCREEN_CAPTURE=0 \
	-DSUPPORT_MESH_GENERATION=0 -DSUPPORT_COMPRESSION_API=0 \
	-I$(Z23RAYLIB_DIR)/src
Z23RAYLIB_CFLAGS := -std=$(ZCL_C_STD) -O2 -Wall -Wextra $(REPRO_CFLAGS) $(Z23RAYLIB_CPPFLAGS) \
	$(SKYCOMBAT_PLATFORM_CPPFLAGS)

# RAYMATH_USE_SIMD_INTRINSICS is the one raymath.h knob the game's own -Wundef
# would trip over, so it is spelled out rather than left undefined.
SKYCOMBAT_WARNINGS := $(filter-out -Wdouble-promotion,$(ZCL_WARN_EXTRA_GATES))
# MinGW GCC 13 implements the c2x dialect but predates this GCC 14 warning.
ifneq ($(and $(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),$(filter -Wflex-array-member-not-at-end,$(SKYCOMBAT_WARNINGS))),)
ifeq ($(shell printf 'int x;' | $(CC) -Werror -Wflex-array-member-not-at-end -fsyntax-only -x c - >/dev/null 2>&1 && printf yes),)
SKYCOMBAT_WARNINGS := $(filter-out -Wflex-array-member-not-at-end,$(SKYCOMBAT_WARNINGS))
endif
endif
SKYCOMBAT_CFLAGS := -std=$(ZCL_C_STD) -O2 -Wall -Wextra -Werror -pedantic $(REPRO_CFLAGS) \
	$(SKYCOMBAT_WARNINGS) \
	$(ZCL_WARN_STRINGOP_OVERFLOW) -D_POSIX_C_SOURCE=200809L \
	$(ZCL_PLATFORM_CPPFLAGS) \
	-DRAYMATH_USE_SIMD_INTRINSICS=0 $(Z23RAYLIB_CPPFLAGS) \
	-I$(SKYCOMBAT_DIR)/include -I$(SKYCOMBAT_DIR)/specifications \
	-I$(SKYCOMBAT_DIR)/modules/compile_time_gdb_proof/include \
	-Iplatform/modules/base/include -Iplatform/modules/platform/include \
	-Iplatform/ports/include \
	-Iplatform/modules/slhdsa/include -Iplatform/modules/sha3/include \
	-Iplatform/modules/json/include -Iplatform/modules/util/include \
	-Icontexts/commons/packages/zbase64/include \
	-Icontexts/commons/packages/zplaytest/include \
	-Icontexts/commons/packages/zsha256/include

Z23RAYLIB_SRCS := $(Z23RAYLIB_DIR)/src/rcore.c $(Z23RAYLIB_DIR)/src/rshapes.c \
	$(Z23RAYLIB_DIR)/src/rtext.c $(Z23RAYLIB_DIR)/src/rtextures.c \
	$(Z23RAYLIB_DIR)/src/rmodels.c
Z23RAYLIB_OBJS := $(patsubst $(Z23RAYLIB_DIR)/src/%.c,$(Z23RAYLIB_OBJ_DIR)/%.o,$(Z23RAYLIB_SRCS))

# Explicit directory list, never a recursive wildcard: a file that appears
# under apps/skycombat without being named here does not silently join a build.
SKYCOMBAT_SRCS := \
	$(wildcard $(SKYCOMBAT_DIR)/src/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/part/expr_*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/controllers/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/core/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/models/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/systems/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/utils/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/src/views/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/modules/compile_time_gdb_proof/*.c) \
	$(wildcard $(SKYCOMBAT_DIR)/modules/compile_time_gdb_proof/src/*.c)
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(ZCL_HOST_OS)),)
SKYCOMBAT_SRCS := $(filter-out $(SKYCOMBAT_DIR)/src/utils/crash_protection.c,$(SKYCOMBAT_SRCS))
endif
SKYCOMBAT_OBJS := $(patsubst $(SKYCOMBAT_DIR)/%.c,$(SKYCOMBAT_OBJ_DIR)/%.o,$(SKYCOMBAT_SRCS))

# The one playable program. The imported tree carries several entry points --
# standalone demos and headless spec runners, each with its own main() -- so
# the binary names its own, and the link set is the exact closure of that
# main's undefined symbols over the other objects. game-check still compiles
# every file; only the link is selective.
SKYCOMBAT_GAME_MAIN := $(SKYCOMBAT_DIR)/src/sky_combat_multiplayer_ultimate.c
SKYCOMBAT_GAME_SRCS := $(SKYCOMBAT_GAME_MAIN) \
	$(SKYCOMBAT_DIR)/src/world_scene_part.c \
	$(SKYCOMBAT_DIR)/src/agent_session.c \
	$(SKYCOMBAT_DIR)/src/agent_resident.c \
	$(SKYCOMBAT_DIR)/src/game_runtime.c \
	$(SKYCOMBAT_DIR)/src/fly_session.c \
	$(SKYCOMBAT_DIR)/src/fly_flight_step.c \
	$(SKYCOMBAT_DIR)/src/fly_checkpoint.c \
	$(SKYCOMBAT_DIR)/src/game_match_reset.c \
	$(SKYCOMBAT_DIR)/src/qa_timing.c \
	$(SKYCOMBAT_DIR)/src/node_telemetry.c \
	$(wildcard $(SKYCOMBAT_DIR)/part/expr_*.c) \
	$(SKYCOMBAT_DIR)/src/controllers/input_controller_fast.c \
	$(SKYCOMBAT_DIR)/src/controllers/input_mvc_fast.c \
	$(SKYCOMBAT_DIR)/src/models/aircraft.c \
	$(SKYCOMBAT_DIR)/src/models/aircraft_manager.c \
	$(SKYCOMBAT_DIR)/src/models/aircraft_responsive.c \
	$(SKYCOMBAT_DIR)/src/models/cyberpunk_world.c \
	$(SKYCOMBAT_DIR)/src/models/input_model_fast.c \
	$(SKYCOMBAT_DIR)/src/models/match_rules.c \
	$(SKYCOMBAT_DIR)/src/models/powerups.c \
	$(SKYCOMBAT_DIR)/src/models/weapons.c \
	$(SKYCOMBAT_DIR)/src/views/camera_controller.c \
	$(SKYCOMBAT_DIR)/src/views/combat_effects.c
SKYCOMBAT_GAME_OBJS := $(patsubst $(SKYCOMBAT_DIR)/%.c,$(SKYCOMBAT_OBJ_DIR)/%.o,$(SKYCOMBAT_GAME_SRCS))

# Gameplay and its mixed entrypoint use separately rounded operations on every
# host. Dedicated views, cosmetic world generation and raylib retain their
# existing policy. Keep raymath local so an external renderer implementation
# cannot supply simulation arithmetic compiled with a different policy.
SKYCOMBAT_SIM_SRCS := $(filter-out $(SKYCOMBAT_DIR)/src/views/% \
	$(SKYCOMBAT_DIR)/src/models/cyberpunk_world.c,$(SKYCOMBAT_GAME_SRCS))
SKYCOMBAT_SIM_OBJS := $(patsubst $(SKYCOMBAT_DIR)/%.c,$(SKYCOMBAT_OBJ_DIR)/%.o,$(SKYCOMBAT_SIM_SRCS))
SKYCOMBAT_SIM_FP_FLAGS := -ffp-contract=off -DRAYMATH_STATIC_INLINE

# Apply the flight clock and RNG at the legacy model entry points. Views
# keep their own providers even when they share a frame with several ticks.
$(addprefix $(SKYCOMBAT_OBJ_DIR)/src/models/,aircraft_manager.o powerups.o weapons.o): private SKYCOMBAT_CFLAGS += -DGetRandomValue=fly_flight_model_random
$(SKYCOMBAT_OBJ_DIR)/src/models/aircraft_manager.o: private SKYCOMBAT_CFLAGS += -Dsky_game_runtime_time=fly_flight_model_time

# The root QA fixture includes the game's main and supplies model stubs.
SKYCOMBAT_QA_FLIGHT_SRCS := $(addprefix $(SKYCOMBAT_DIR)/src/,fly_flight_step.c fly_session.c)
$(BIN_DIR)/skycombat-qa-entrypoint$(ZCL_HOST_EXEEXT): private SKYCOMBAT_SUPPORT_SRCS += $(SKYCOMBAT_QA_FLIGHT_SRCS)
$(BIN_DIR)/skycombat-qa-entrypoint$(ZCL_HOST_EXEEXT): $(SKYCOMBAT_QA_FLIGHT_SRCS)

# These objects require raylib's portable headers, not a window-system SDK.
# The real game still probes its platform before compiling raylib and views.
$(SKYCOMBAT_SIM_OBJS): $(SKYCOMBAT_OBJ_DIR)/%.o: $(SKYCOMBAT_DIR)/%.c $(SKYCOMBAT_MAKE_INPUTS)
	@mkdir -p $(dir $@)
	$(CC) $(SKYCOMBAT_CFLAGS) $(SKYCOMBAT_SIM_FP_FLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@

# `z23-skycombat --version` names the source tree this binary was built from,
# through the node's own mechanism: the Makefile's BUILD_SOURCE_ID, baked as
# ZCL_BUILD_SOURCE_ID into this one object. The identity stamp is a prerequisite
# so the object is rebuilt whenever the source identity changes. A standalone
# copy defines neither, and the program then reports "unknown".
SKYCOMBAT_IDENTITY_OBJ := $(SKYCOMBAT_OBJ_DIR)/src/sky_combat_multiplayer_ultimate.o
$(SKYCOMBAT_IDENTITY_OBJ): $(BUILD_IDENTITY_STAMP)
$(SKYCOMBAT_IDENTITY_OBJ): SKYCOMBAT_CFLAGS += $(BUILD_IDENTITY_CPPFLAGS)

# The probe is a FILE target, not just a phony one. Only raylib's SDK-using
# objects take it as an order-only prerequisite; game/support objects consume
# portable declarations and remain available to headless tests. Under `make -j`
# the stamp prevents SDK-using objects from starting before a named refusal.
# FORCE keeps the probe honest on every run without dirtying a single object.
SKYCOMBAT_PLATFORM_STAMP := $(SKYCOMBAT_OBJ_DIR)/.platform-ok
.PHONY: FORCE

$(SKYCOMBAT_PLATFORM_STAMP): FORCE
	@mkdir -p $(dir $@)
	@missing=""; \
	for h in $(SKYCOMBAT_PLATFORM_HEADERS); do \
	  [ -e "/usr/include/$$h" ] || [ -e "/usr/local/include/$$h" ] || missing="$$missing $$h"; \
	done; \
	if [ -n "$$missing" ]; then \
	  echo "game_platform_headers_missing:$$missing"; \
	  exit 2; \
	fi
	@touch $@

$(Z23RAYLIB_OBJ_DIR)/%.o: $(Z23RAYLIB_DIR)/src/%.c $(SKYCOMBAT_MAKE_INPUTS) | $(SKYCOMBAT_PLATFORM_STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(Z23RAYLIB_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@

# These application TUs consume portable raylib declarations, not SDK headers.
# Only raylib's platform TUs (above) need the native SDK admission probe.
$(SKYCOMBAT_OBJ_DIR)/%.o: $(SKYCOMBAT_DIR)/%.c $(SKYCOMBAT_MAKE_INPUTS)
	@mkdir -p $(dir $@)
	$(CC) $(SKYCOMBAT_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@

$(Z23RAYLIB_LIB): $(Z23RAYLIB_OBJS) $(SKYCOMBAT_MAKE_INPUTS)
	@mkdir -p $(dir $@)
	@rm -f $@
	$(AR) rcs $@ $(Z23RAYLIB_OBJS)

.PHONY: game-platform-probe game game-check
# One typed refusal, never a wall of "No such file" from the preprocessor.
game-platform-probe: $(SKYCOMBAT_PLATFORM_STAMP)

$(SKYCOMBAT_OBJ_DIR)/src/sky_combat_multiplayer_ultimate.o: $(SKYCOMBAT_DIR)/part/expr_use.h $(SKYCOMBAT_DIR)/part/expr_format.h
$(SKYCOMBAT_OBJ_DIR)/src/fly_pilot_input.o $(SKYCOMBAT_OBJ_DIR)/src/fly_predict.o: private SKYCOMBAT_CFLAGS += -Iplatform/modules/znetplay/include
$(SKYCOMBAT_OBJ_DIR)/src/fly_snapshots.o: private SKYCOMBAT_CFLAGS += -Iplatform/modules/znetplay/include -Iplatform/modules/codec/include
$(SKYCOMBAT_OBJ_DIR)/src/openworld_wsi.o: private SKYCOMBAT_CFLAGS += -Icontexts/commons/packages/zvulkan/include
$(patsubst $(SKYCOMBAT_DIR)/%.c,$(SKYCOMBAT_OBJ_DIR)/%.o,$(wildcard $(SKYCOMBAT_DIR)/part/*.c)): $(SKYCOMBAT_DIR)/part/expr_format.h

# Standalone canonical reader/hash support: no core/engine or node link.
SKYCOMBAT_SUPPORT_SRCS := platform/modules/platform/src/positioned_file.c \
	$(addprefix platform/modules/slhdsa/src/,hash.c fors.c wots.c tree.c params.c slhdsa.c) \
	$(addprefix platform/modules/sha3/src/,sha3.c keccak_p1600_dispatch.c keccak_p1600_x86.c keccak_p1600_arm.c) \
	platform/modules/base/src/safe_alloc.c platform/modules/base/src/cleanse.c \
	platform/modules/json/src/json.c platform/modules/util/src/png_writer.c \
	contexts/commons/packages/zbase64/src/zbase64.c \
	contexts/commons/packages/zplaytest/src/zplaytest.c \
	contexts/commons/packages/zsha256/src/zsha256.c
SKYCOMBAT_SUPPORT_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/support/,$(SKYCOMBAT_SUPPORT_SRCS:.c=.o))
$(SKYCOMBAT_OBJ_DIR)/support/%.o: %.c $(SKYCOMBAT_MAKE_INPUTS)
	@mkdir -p $(@D)
	$(CC) $(SKYCOMBAT_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@

# Compilation inputs, not a standalone build recipe or a host SDK. Header
# directories are a conservative export set; translation units retain their
# existing ordered lists above. Included vendor .c files are inputs, not extra
# link objects. The default game has no external image/model/font asset files.
SKYCOMBAT_HEADER_DIRS := $(SKYCOMBAT_DIR)/include/sky_combat \
	$(addprefix $(SKYCOMBAT_DIR)/include/sky_combat/,controllers models utils views)
SKYCOMBAT_GAME_HEADERS := $(wildcard $(addsuffix /*.h,$(SKYCOMBAT_HEADER_DIRS))) \
	$(SKYCOMBAT_DIR)/part/expr_format.h $(SKYCOMBAT_DIR)/part/expr_use.h
SKYCOMBAT_SUPPORT_HEADERS := platform/modules/base/include/base/safe_alloc.h \
	platform/modules/slhdsa/include/slhdsa/slhdsa.h platform/modules/slhdsa/include/slhdsa/slhdsa_kat.h \
	platform/modules/slhdsa/src/slhdsa_internal.h platform/modules/sha3/include/sha3/sha3.h \
	platform/modules/sha3/src/keccak_p1600_internal.h platform/modules/sha3/src/keccak_p1600_round.h \
	platform/modules/base/include/base/cleanse.h platform/modules/base/include/base/hex.h \
	platform/modules/base/include/base/serialize_le.h platform/modules/base/include/base/result.h \
	platform/modules/base/include/base/format_attribute.h platform/modules/json/include/json/json.h \
	platform/modules/platform/include/platform/positioned_file.h \
	platform/modules/platform/include/platform/windows_path.h \
	platform/modules/platform/src/windows_path_internal.h \
	platform/modules/platform/include/platform/resident_wire.h \
	platform/modules/util/include/util/png_writer.h platform/modules/util/include/util/safe_alloc.h \
	platform/modules/util/include/util/result.h \
	contexts/commons/packages/zbase64/include/zbase64/zbase64.h \
	contexts/commons/packages/zplaytest/include/zplaytest/zplaytest.h \
	contexts/commons/packages/zsha256/include/zsha256/zsha256.h
Z23RAYLIB_INCLUDE_INPUTS := $(addprefix $(Z23RAYLIB_DIR)/src/,config.h raylib.h \
	raymath.h rcamera.h rgestures.h rlgl.h platforms/rcore_desktop_rgfw.c \
	external/RGFW/RGFW.h external/RGFW/deps/minigamepad.h external/glad.h \
	external/rprand.h external/stb_image_resize2.h external/stb_perlin.h \
	external/fix_win32_compatibility.h external/win32_clipboard.h)
# The Linux window-system closure: the exact X11/GL headers `cc -M` reports
# for rcore.c under the Linux flags, plus XDL. Named on every host, so a
# package seeded anywhere still builds on Linux with no -dev package.
SKYCOMBAT_X11_INPUTS := $(addprefix vendor/x11/include/X11/,X.h Xatom.h \
	Xdefs.h Xfuncproto.h Xlib.h Xosdefs.h Xresource.h Xutil.h XKBlib.h \
	cursorfont.h keysym.h keysymdef.h Xcursor/Xcursor.h \
	extensions/XI2.h extensions/XInput2.h extensions/XKB.h \
	extensions/XKBstr.h extensions/Xfixes.h extensions/Xge.h \
	extensions/Xrandr.h extensions/Xrender.h extensions/randr.h \
	extensions/render.h extensions/shape.h extensions/shapeconst.h \
	extensions/sync.h extensions/syncconst.h extensions/xfixeswire.h) \
	$(addprefix vendor/x11/include/GL/,gl.h glx.h glxext.h) vendor/xdl/XDL.h
SKYCOMBAT_GAME_CLOSURE = $(sort $(patsubst ./%,%,$(SKYCOMBAT_GAME_SRCS) $(SKYCOMBAT_SUPPORT_SRCS) \
	$(Z23RAYLIB_SRCS) $(SKYCOMBAT_GAME_HEADERS) $(SKYCOMBAT_SUPPORT_HEADERS) \
	$(Z23RAYLIB_INCLUDE_INPUTS) $(SKYCOMBAT_X11_INPUTS) $(SKYCOMBAT_MAKE_INPUTS)))
.PHONY: print-game-closure
print-game-closure:
	@set -eu; for input in $(SKYCOMBAT_GAME_CLOSURE); do \
	  test -f "$$input" || { printf 'game input missing or not regular: %s\n' "$$input" >&2; exit 2; }; \
	done; printf '%s\n' $(SKYCOMBAT_GAME_CLOSURE)

# Rebuild on real transitive include changes, and retain the compiler's input
# evidence for closure qualification. Pure queries never read warm depfiles.
ifeq ($(strip $(ZCL_INVENTORY_LINT_ONLY) $(SKYCOMBAT_QUERY_ONLY)),)
-include $(SKYCOMBAT_GAME_OBJS:.o=.d) $(SKYCOMBAT_SUPPORT_OBJS:.o=.d) $(Z23RAYLIB_OBJS:.o=.d)
endif

game: $(SKYCOMBAT_IMAGE)
	@echo "game: built $(SKYCOMBAT_IMAGE) (not run: it opens a window)"

$(SKYCOMBAT_IMAGE): $(SKYCOMBAT_SUPPORT_OBJS) $(SKYCOMBAT_GAME_OBJS) $(Z23RAYLIB_LIB) $(SKYCOMBAT_MAKE_INPUTS)
	@mkdir -p $(dir $@)
	$(CC) $(SKYCOMBAT_CFLAGS) $(SKYCOMBAT_SUPPORT_OBJS) $(SKYCOMBAT_GAME_OBJS) $(Z23RAYLIB_LIB) \
		$(SKYCOMBAT_HOST_LIBS) -o $@

OPENWORLD_IMAGE ?= $(BIN_DIR)/z23-openworld
OPENWORLD_WEATHER_PACKAGES := zatmosphere zclouds zocean zskyatmos zvolfog zweather zwindfield zweatherlight
OPENWORLD_WEATHER_CPPFLAGS := $(foreach pkg,$(OPENWORLD_WEATHER_PACKAGES),-Icontexts/commons/packages/$(pkg)/include)

# OpenWorld feature drop-in extension hooks (see features.d/README.md).
# Fragments under apps/skycombat/features.d/*.mk append to these variables so
# parallel OpenWorld features do not conflict on skycombat.mk. They affect only
# z23-openworld and openworld-feature-tests, never SKYCOMBAT_CFLAGS,
# z23-skycombat, or print-game-closure.
OPENWORLD_FEATURE_CPPFLAGS :=
OPENWORLD_FEATURE_SRCS :=
OPENWORLD_FEATURE_HEADERS :=
OPENWORLD_FEATURE_TESTS :=
OPENWORLD_FEATURE_LDFLAGS :=

OPENWORLD_MODULE_PLAN := $(SKYCOMBAT_OBJ_DIR)/openworld-module-plan.txt
OPENWORLD_MODULE_BUILD_BIN := $(BIN_DIR)/z23-game-module-build

OPENWORLD_FEATURE_MKS := $(sort $(wildcard $(SKYCOMBAT_DIR)/features.d/*.mk))
ifneq ($(OPENWORLD_FEATURE_MKS),)
include $(OPENWORLD_FEATURE_MKS)
endif

# Exclude OpenWorld-only headers from SKYCOMBAT_GAME_HEADERS so drop-in
# features never leak into print-game-closure or the seeded game package.
OPENWORLD_FEATURE_HEADERS_EXCL := $(OPENWORLD_FEATURE_HEADERS) \
	$(patsubst apps/skycombat/%,$(SKYCOMBAT_DIR)/%,$(OPENWORLD_FEATURE_HEADERS)) \
	$(patsubst ./%,$(SKYCOMBAT_DIR)/%,$(OPENWORLD_FEATURE_HEADERS))
SKYCOMBAT_GAME_HEADERS := $(filter-out $(OPENWORLD_FEATURE_HEADERS_EXCL),$(SKYCOMBAT_GAME_HEADERS))

OPENWORLD_CFLAGS := $(SKYCOMBAT_CFLAGS) $(OPENWORLD_WEATHER_CPPFLAGS) $(OPENWORLD_FEATURE_CPPFLAGS)
OPENWORLD_WEATHER_SRCS := \
	contexts/commons/packages/zatmosphere/src/zatmosphere.c \
	contexts/commons/packages/zclouds/src/field.c \
	contexts/commons/packages/zclouds/src/zclouds.c \
	contexts/commons/packages/zocean/src/fft2d.c \
	contexts/commons/packages/zocean/src/ocean_fft.c \
	contexts/commons/packages/zocean/src/vol_clouds.c \
	contexts/commons/packages/zocean/src/zocean.c \
	contexts/commons/packages/zskyatmos/src/zskyatmos.c \
	contexts/commons/packages/zvolfog/src/zvolfog.c \
	contexts/commons/packages/zweather/src/ephemeris.c \
	contexts/commons/packages/zweather/src/weather_state.c \
	contexts/commons/packages/zweather/src/wind_surface.c \
	contexts/commons/packages/zweather/src/zweather.c \
	contexts/commons/packages/zweatherlight/src/zweatherlight.c \
	contexts/commons/packages/zwindfield/src/zwindfield.c
OPENWORLD_BASE_SUPPORT_SRCS := \
	contexts/commons/packages/zplaytest/src/zplaytest.c \
	platform/modules/platform/src/clock.c \
	platform/adapters/outbound/media/src/zgpu_vulkan.c
OPENWORLD_WEATHER_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/support/,$(OPENWORLD_WEATHER_SRCS:.c=.o))
OPENWORLD_BASE_SUPPORT_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/support/,$(OPENWORLD_BASE_SUPPORT_SRCS:.c=.o))

# Deduplicate drop-in sources and split app-local TUs from external
# (contexts/commons/packages/, platform/) TUs. External feature TUs compile
# into $(SKYCOMBAT_OBJ_DIR)/openworld-features/ so they never collide with
# SKYCOMBAT_SUPPORT_OBJS or OPENWORLD_WEATHER_OBJS.
OPENWORLD_FEATURE_SRCS_NORM := $(sort $(patsubst apps/skycombat/%,$(SKYCOMBAT_DIR)/%,$(OPENWORLD_FEATURE_SRCS)))
OPENWORLD_FEATURE_APP_SRCS := $(filter $(SKYCOMBAT_DIR)/%.c,$(OPENWORLD_FEATURE_SRCS_NORM))
OPENWORLD_FEATURE_APP_OBJS := $(patsubst $(SKYCOMBAT_DIR)/%.c,$(SKYCOMBAT_OBJ_DIR)/%.o,$(OPENWORLD_FEATURE_APP_SRCS))
OPENWORLD_FEATURE_EXT_SRCS := $(filter-out $(SKYCOMBAT_DIR)/%.c $(OPENWORLD_WEATHER_SRCS) $(OPENWORLD_BASE_SUPPORT_SRCS),$(OPENWORLD_FEATURE_SRCS_NORM))
OPENWORLD_FEATURE_EXT_OBJS := $(addprefix $(SKYCOMBAT_OBJ_DIR)/openworld-features/,$(OPENWORLD_FEATURE_EXT_SRCS:.c=.o))

OPENWORLD_APP_OBJS := $(sort \
	$(addprefix $(SKYCOMBAT_OBJ_DIR)/src/,openworld_tv.o openworld_video_feed.o \
		openworld_house_tv.o openworld_scene.o openworld_weather.o gpu_runtime.o openworld_zgpu_loader.o qa_timing.o) \
	$(OPENWORLD_FEATURE_APP_OBJS))
OPENWORLD_OBJS := $(OPENWORLD_APP_OBJS) $(OPENWORLD_WEATHER_OBJS) $(OPENWORLD_BASE_SUPPORT_OBJS) \
	$(OPENWORLD_FEATURE_EXT_OBJS)

OPENWORLD_APP_COMPILE_OBJS := $(filter-out $(SKYCOMBAT_GAME_OBJS),$(OPENWORLD_APP_OBJS))
ifneq ($(OPENWORLD_APP_COMPILE_OBJS),)
$(OPENWORLD_APP_COMPILE_OBJS): $(SKYCOMBAT_OBJ_DIR)/%.o: $(SKYCOMBAT_DIR)/%.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@
endif

$(OPENWORLD_WEATHER_OBJS): $(SKYCOMBAT_OBJ_DIR)/support/%.o: %.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@

ifneq ($(OPENWORLD_FEATURE_EXT_OBJS),)
$(OPENWORLD_FEATURE_EXT_OBJS): $(SKYCOMBAT_OBJ_DIR)/openworld-features/%.o: %.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_CFLAGS) -MD -MP -MF $(@:.o=.d) -c $< -o $@
endif

.PHONY: openworld openworld-windows openworld-feature-tests redshift-preview-bin FORCE
openworld: $(OPENWORLD_IMAGE)
$(OPENWORLD_IMAGE): $(OPENWORLD_OBJS) $(Z23RAYLIB_LIB) $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(OPENWORLD_OBJS) $(Z23RAYLIB_LIB) $(OPENWORLD_FEATURE_LDFLAGS) $(SKYCOMBAT_HOST_LIBS) -o $@

REDSHIFT_PREVIEW_IMAGE ?= $(BIN_DIR)/z23-redshift$(ZCL_HOST_EXEEXT)
REDSHIFT_PREVIEW_MAIN_OBJ := $(SKYCOMBAT_OBJ_DIR)/src/openworld_house_tv_redshift_preview.o
REDSHIFT_PREVIEW_OBJS := $(REDSHIFT_PREVIEW_MAIN_OBJ) $(filter-out $(SKYCOMBAT_OBJ_DIR)/src/openworld_house_tv.o,$(OPENWORLD_OBJS))

redshift-preview-bin: $(REDSHIFT_PREVIEW_IMAGE)
$(REDSHIFT_PREVIEW_MAIN_OBJ): $(SKYCOMBAT_DIR)/src/openworld_house_tv.c $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) -DZ23_REDSHIFT_STANDALONE_DEFAULT=1 -MD -MP -MF $(@:.o=.d) -c $< -o $@

$(REDSHIFT_PREVIEW_IMAGE): $(REDSHIFT_PREVIEW_OBJS) $(Z23RAYLIB_LIB) $(SKYCOMBAT_MAKE_INPUTS) $(OPENWORLD_FEATURE_MKS)
	@mkdir -p $(dir $@)
	$(CC) $(OPENWORLD_CFLAGS) $(REDSHIFT_PREVIEW_OBJS) $(Z23RAYLIB_LIB) $(OPENWORLD_FEATURE_LDFLAGS) $(REDSHIFT_PREVIEW_LDFLAGS) $(SKYCOMBAT_HOST_LIBS) -o $@

openworld-feature-tests: $(OPENWORLD_FEATURE_TESTS)

openworld-windows:
	$(MAKE) -f $(SKYCOMBAT_RECIPE) openworld ZCL_HOST_OS=MINGW64 CC=x86_64-w64-mingw32-gcc AR=x86_64-w64-mingw32-ar \
		BUILD_DIR=$(BUILD_DIR)/openworld-cross OPENWORLD_IMAGE=$(BIN_DIR)/z23-openworld.exe

ifeq ($(strip $(ZCL_INVENTORY_LINT_ONLY) $(SKYCOMBAT_QUERY_ONLY)),)
-include $(OPENWORLD_OBJS:.o=.d)
endif

# Freeze from the repository root. The resulting plan is read directly by the
# module builder, with include paths relative to the same working directory.
OPENWORLD_MODULE_PLAN := $(SKYCOMBAT_OBJ_DIR)/openworld-module-plan.txt
OPENWORLD_MODULE_CC = $(or $(ZCL_CC_PLAIN),$(lastword $(CC)))
OPENWORLD_MODULE_CFLAGS := -std=c23 -O1 -fPIC -Wall -Wextra -Werror -pedantic
OPENWORLD_MODULE_INCLUDES := -I$(SKYCOMBAT_DIR)/include \
	$(addprefix -Icontexts/commons/packages/,$(addsuffix /include,zbase64 zgpu zplaytest zsha256)) \
	-I$(Z23RAYLIB_DIR)/src

.PHONY: openworld-module-plan openworld-module-build-test hotcc-live-test
openworld-module-plan: $(OPENWORLD_MODULE_PLAN)

$(OPENWORLD_MODULE_PLAN): FORCE
	@mkdir -p $(@D)
	@set -eu; \
	cc=$$(command -v '$(subst ','"'"',$(OPENWORLD_MODULE_CC))'); \
	case "$$cc" in /*) ;; *) cc="$$PWD/$$cc";; esac; \
	tmp=$$(mktemp "$@.XXXXXX"); \
	trap 'rm -f "$$tmp" "$$tmp.so"' EXIT; \
	trap 'exit 1' HUP INT TERM; \
	id=$$("$$cc" --version); id=$$(printf '%s\n' "$$id" | sed -n '1p'); \
	linker=; \
	for flag in -fuse-ld=lld -fuse-ld=mold ''; do \
	  if printf 'int zcl_module_link_probe(void) { return 0; }\n' | \
	     "$$cc" $(OPENWORLD_MODULE_CFLAGS) $$flag -shared -x c - -o "$$tmp.so" >/dev/null 2>&1; then \
	    linker=$$flag; break; \
	  fi; \
	  if [ -z "$$flag" ]; then echo "openworld-module-plan: $$cc cannot link a C23 shared module" >&2; exit 1; fi; \
	done; \
	printf '%s\n' "CC=$$cc" 'C_STD=c23' 'CFLAGS=$(OPENWORLD_MODULE_CFLAGS)' \
	  'INCLUDES=$(OPENWORLD_MODULE_INCLUDES)' "LINKER_FLAG=$$linker" \
	  'PCH_SRC=apps/skycombat/include/game_module_abi.h' 'PCH_OUT=game_module_abi.h' "COMPILER_ID=$$id" > "$$tmp"; \
	mv -f "$$tmp" "$@"

OPENWORLD_MODULE_BUILD_BIN := $(BIN_DIR)/z23-game-module-build
OPENWORLD_MODULE_TEST_BIN := $(BIN_DIR)/openworld-module-build-test
HOTCC_LIVE_TEST_BIN := $(BIN_DIR)/hotcc-live-daemon-test
OPENWORLD_MODULE_SHA3 := platform/modules/sha3/src/sha3.c
OPENWORLD_MODULE_TOOL_FLAGS := $(OPENWORLD_MODULE_CFLAGS) -Iapps/skycombat/include -D_POSIX_C_SOURCE=200809L \
	-Iplatform/modules/base/include -Iplatform/modules/sha3/include
OPENWORLD_MODULE_SHA3_HEADERS := platform/modules/sha3/include/sha3/sha3.h \
	platform/modules/sha3/src/keccak_p1600_internal.h platform/modules/sha3/src/keccak_p1600_round.h \
	platform/modules/base/include/base/serialize_le.h platform/modules/base/include/base/hex.h

$(OPENWORLD_MODULE_BUILD_BIN): tools/dev/game_module_build_main.c tools/dev/devloop_game_module_build.c \
	tools/dev/devloop_game_module_daemon.c \
	engine/modules/hotswap/src/dev_library.c engine/modules/hotswap/include/hotswap/dev_library.h \
	tools/dev/devloop_game_module_deps.c \
	apps/skycombat/include/game_module_abi.h tools/dev/devloop_game_module_build.h platform/modules/base/src/safe_alloc.c \
	platform/modules/base/include/base/safe_alloc.h \
	$(OPENWORLD_MODULE_SHA3) $(OPENWORLD_MODULE_SHA3_HEADERS) $(SKYCOMBAT_RECIPE)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_MODULE_TOOL_FLAGS) -DZCL_DEV_BUILD -Iengine/modules/hotswap/include $(filter %.c,$^) $(if $(filter Linux,$(ZCL_HOST_OS)),-ldl) -o $@

$(OPENWORLD_MODULE_TEST_BIN): tests/fixtures/skycombat_qa/game_module_build.c \
	$(OPENWORLD_MODULE_SHA3) $(OPENWORLD_MODULE_SHA3_HEADERS) platform/modules/json/src/json.c \
	platform/modules/json/include/json/json.h platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c $(SKYCOMBAT_RECIPE)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_MODULE_TOOL_FLAGS) -Iplatform/modules/json/include $(filter %.c,$^) \
		$(if $(filter Linux,$(ZCL_HOST_OS)),-ldl) -o $@

$(HOTCC_LIVE_TEST_BIN): tests/fixtures/skycombat_qa/hotcc_live_daemon_test.c \
	apps/skycombat/part/pe_admit.c apps/skycombat/part/pe_load.h \
	apps/skycombat/include/game_module_abi.h \
	$(OPENWORLD_MODULE_SHA3) $(OPENWORLD_MODULE_SHA3_HEADERS) platform/modules/json/src/json.c \
	platform/modules/json/include/json/json.h platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c $(SKYCOMBAT_RECIPE)
	@mkdir -p $(@D)
	$(CC) $(OPENWORLD_MODULE_TOOL_FLAGS) -Iplatform/modules/json/include -Iapps/skycombat/part \
		$(filter %.c,$^) $(if $(filter Linux,$(ZCL_HOST_OS)),-ldl) -o $@

openworld-module-build-test: $(OPENWORLD_MODULE_PLAN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_TEST_BIN)
	$(OPENWORLD_MODULE_TEST_BIN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_PLAN)
	$(OPENWORLD_MODULE_TEST_BIN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_PLAN) --pch
	@if command -v x86_64-w64-mingw32-gcc >/dev/null; then \
	  $(OPENWORLD_MODULE_TEST_BIN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_PLAN) --pch --target=win64; \
	fi

hotcc-live-test: $(OPENWORLD_MODULE_PLAN) $(OPENWORLD_MODULE_BUILD_BIN) $(HOTCC_LIVE_TEST_BIN) test-openworld-live-mod
	$(HOTCC_LIVE_TEST_BIN) $(OPENWORLD_MODULE_BUILD_BIN) $(OPENWORLD_MODULE_PLAN)

WINDOWS_PREVIEW_DIR ?= $(BUILD_DIR)/preview/z23-live-windows
Z23_AIRCRAFT_ASSETS_DIR ?=
REDSHIFT_AIRCRAFT_BLOBS := \
	0e/0ed9f213e399e1718a4209451923d1e89f7003c8ab326731087ef2474b85a602 \
	d0/d0119b35dc1a1c706cddfda56302ee37adbde507c18ab0d1ac1aa136bb10ecc4 \
	83/834b65836b84e72e23f1e0ead28d33a456a481f3a9db5673059d8c8418e2321f

.PHONY: windows-preview
windows-preview: redshift-preview-bin
	@set -eu; \
	stage='$(WINDOWS_PREVIEW_DIR)'; \
	bin='$(BIN_DIR)/z23-redshift$(ZCL_HOST_EXEEXT)'; \
	if [ ! -f "$$bin" ] && [ -f '$(BIN_DIR)/z23-redshift.exe' ]; then \
	  bin='$(BIN_DIR)/z23-redshift.exe'; \
	elif [ ! -f "$$bin" ] && [ -f '$(BIN_DIR)/z23-redshift' ]; then \
	  bin='$(BIN_DIR)/z23-redshift'; \
	fi; \
	if [ ! -f "$$bin" ]; then \
	  printf 'windows-preview: missing preview binary %s (build redshift-preview-bin first)\n' "$$bin" >&2; \
	  exit 1; \
	fi; \
	assets_src='$(Z23_AIRCRAFT_ASSETS_DIR)'; \
	if [ -z "$$assets_src" ]; then \
	  if [ -f './assets/manifests/redshift-kit.json' ]; then \
	    assets_src='./assets'; \
	  else \
	    printf '%s\n' \
	      'windows-preview: verified Apache-2.0 aircraft assets not found.' \
	      'Pass Z23_AIRCRAFT_ASSETS_DIR=/path/to/assets containing manifests/redshift-kit.json' \
	      'and the 3 verified SHA3-256 blobs under blobs/<prefix>/<sha3>, or place them in ./assets/.' \
	      'Refusing to read ~/.z23/assets so unverified world/pilot GLBs never leak into public bundles.' >&2; \
	    exit 1; \
	  fi; \
	fi; \
	if [ ! -f "$$assets_src/manifests/redshift-kit.json" ]; then \
	  printf 'windows-preview: missing %s/manifests/redshift-kit.json\n' "$$assets_src" >&2; \
	  exit 1; \
	fi; \
	for rel in $(REDSHIFT_AIRCRAFT_BLOBS); do \
	  if [ ! -f "$$assets_src/blobs/$$rel" ]; then \
	    printf 'windows-preview: missing verified aircraft blob %s/blobs/%s\n' "$$assets_src" "$$rel" >&2; \
	    exit 1; \
	  fi; \
	done; \
	if ! command -v sha256sum >/dev/null 2>&1; then \
	  printf 'windows-preview: sha256sum is required to generate SHA256SUMS.txt\n' >&2; \
	  exit 1; \
	fi; \
	rm -rf "$$stage"; \
	mkdir -p "$$stage/examples/live" "$$stage/include/sky_combat" "$$stage/docs" "$$stage/assets/manifests"; \
	cp "$$bin" "$$stage/$$(basename "$$bin")"; \
	cp '$(SKYCOMBAT_DIR)/examples/live/flight_rules.c' "$$stage/examples/live/flight_rules.c"; \
	cp '$(SKYCOMBAT_DIR)/examples/live/world_look.glsl' "$$stage/examples/live/world_look.glsl"; \
	cp '$(SKYCOMBAT_DIR)/include/sky_combat/rs_live_rules.h' "$$stage/include/sky_combat/rs_live_rules.h"; \
	cp '$(SKYCOMBAT_DIR)/include/game_module_abi.h' "$$stage/include/game_module_abi.h"; \
	cp LICENSE "$$stage/LICENSE"; \
	cp NOTICE "$$stage/NOTICE"; \
	cp '$(Z23RAYLIB_DIR)/LICENSE' "$$stage/THIRD_PARTY_RAYLIB_LICENSE.txt"; \
	cp vendor/typography/LICENSE.inter "$$stage/LICENSE.inter"; \
	cp vendor/typography/LICENSE.stb "$$stage/LICENSE.stb"; \
	cp docs/REDSHIFT_QUICKSTART.md "$$stage/docs/REDSHIFT_QUICKSTART.md"; \
	cp "$$assets_src/manifests/redshift-kit.json" "$$stage/assets/manifests/redshift-kit.json"; \
	for rel in $(REDSHIFT_AIRCRAFT_BLOBS); do \
	  mkdir -p "$$stage/assets/blobs/$$(dirname "$$rel")"; \
	  cp "$$assets_src/blobs/$$rel" "$$stage/assets/blobs/$$rel"; \
	done; \
	( cd "$$stage" && \
	  LC_ALL=C find . -type f ! -name 'SHA256SUMS.txt' | \
	  sed 's|^\./||' | \
	  LC_ALL=C sort | \
	  while IFS= read -r f; do sha256sum "$$f"; done > SHA256SUMS.txt ); \
	printf 'windows-preview: staged %s (verified with SHA256SUMS.txt)\n' "$$stage"
