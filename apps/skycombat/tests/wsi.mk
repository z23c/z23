# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
# From repository root, devbuild --wait --class normal make -f apps/skycombat/tests/wsi.mk check
app := apps/skycombat
vk := contexts/commons/packages/zvulkan
flags := -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Wdouble-promotion -I$(app)/include -I$(vk)/include
sources := $(app)/src/openworld_zgpu_loader.c $(addprefix $(vk)/src/,vk_device.c vk_loader.c zvulkan.c)
test := build/bin/test-openworld-wsi
.PHONY: check
check: $(test)
	$(test)
	xvfb-run -a $(test) xlib

$(test): $(app)/tests/test_openworld_wsi.c $(app)/src/openworld_wsi.c $(app)/include/sky_combat/openworld_wsi.h $(sources) $(vk)/include/zvulkan/zvulkan.h
	mkdir -p $(@D)
	$(CC) $(flags) -fsyntax-only $(app)/src/openworld_wsi.c
	$(CC) $(flags) $< $(sources) -ldl -lX11 -o $@

.PHONY: win32-check
win32-check:
	clang --target=x86_64-w64-windows-gnu $(flags) -fsyntax-only $(app)/src/openworld_wsi.c $(sources)
