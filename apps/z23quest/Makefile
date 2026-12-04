# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
ROOT := ../..
CC := clang
CPPFLAGS := -D_POSIX_C_SOURCE=200809L -Isrc -I$(ROOT)/platform/modules/astro/include -I$(ROOT)/contexts/commons/modules/metaverse/include -I$(ROOT)/platform/modules/sha3/include -I$(ROOT)/platform/modules/base/include
CFLAGS := -std=c23 -O2 -Wall -Wextra -Werror -pedantic
MODULES := $(wildcard $(ROOT)/platform/modules/astro/src/*.c) $(addprefix $(ROOT)/contexts/commons/modules/metaverse/src/,character_sheet.c character_sheet_text.c property_id.c) $(ROOT)/platform/modules/sha3/src/sha3.c
LIB := src/zq_state.c src/zq_scan.c src/zq_render.c $(MODULES)
.PHONY: all test clean
all: z23-quest
z23-quest: src/zq_main.c $(LIB) src/zq_types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) src/zq_main.c $(LIB) -o $@
test: tests/test_z23quest
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./tests/test_z23quest
tests/test_z23quest: tests/test_z23quest.c $(LIB) src/zq_types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -g -fsanitize=address,undefined tests/test_z23quest.c $(LIB) -o $@
clean:
	rm -f z23-quest tests/test_z23quest
