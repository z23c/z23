# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# Run from the checkout with devbuild --wait make -C apps/skycombat/tests check sanitize
KIT ?= $(HOME)/assets/aurora-agent-kit/Z23-Aurora
OUT ?= ../../../build/skycombat-tests
SOURCES := test_aurora_core.c $(wildcard ../src/aurora_*.c)
HEADERS := $(wildcard ../include/sky_combat/aurora_*.h)
FLAGS := -I../include -std=c23 -O2 -Wall -Wextra -Werror -pedantic

.PHONY: check sanitize
check: $(OUT)/aurora
	"$<" "$(KIT)" $(CAPTURE)
sanitize: $(OUT)/aurora-san
	"$<" "$(KIT)"
$(OUT)/aurora-san: FLAGS += -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g
$(OUT)/aurora $(OUT)/aurora-san: $(SOURCES) $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(CC) $(FLAGS) $(SOURCES) -lm -o "$@"
