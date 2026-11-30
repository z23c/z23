# Teaching fixtures share the root build's flags, objects and epoch.
# From the repository root: make -j8 -C docs/examples run-06_htlc_swap
EXAMPLE_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)

ifneq ($(CURDIR),$(EXAMPLE_ROOT))
.DEFAULT_GOAL := all
.PHONY: all run clean examples-clean
all run:
	$(MAKE) -C $(EXAMPLE_ROOT) -f docs/examples/Makefile examples-$@
clean examples-clean:
	rm -rf "$(EXAMPLE_ROOT)/docs/examples/bin" "$(EXAMPLE_ROOT)/docs/examples/obj"
run-%:
	$(MAKE) -C $(EXAMPLE_ROOT) -f docs/examples/Makefile examples-run-$*
else
ifeq ($(MAKECMDGOALS),examples-clean)
.PHONY: examples-clean
examples-clean:
	rm -rf "$(EXAMPLE_ROOT)/docs/examples/bin" "$(EXAMPLE_ROOT)/docs/examples/obj"
else
include Makefile

EXAMPLE_DIR := docs/examples
EXAMPLE_BIN_DIR := $(EXAMPLE_DIR)/bin/$(TEST_FAST_COMPILE_EPOCH)
EXAMPLE_OBJ_DIR := $(EXAMPLE_DIR)/obj/$(TEST_FAST_COMPILE_EPOCH)
EXAMPLE_RESPONSE_DIR := $(EXAMPLE_OBJ_DIR)
EXAMPLE_SOURCES := $(filter-out $(EXAMPLE_DIR)/_shim.c,$(wildcard $(EXAMPLE_DIR)/*.c))
EXAMPLE_NAMES := $(basename $(notdir $(EXAMPLE_SOURCES)))
EXAMPLE_BINS := $(addprefix $(EXAMPLE_BIN_DIR)/,$(EXAMPLE_NAMES))
EXAMPLE_OBJECTS := $(patsubst $(EXAMPLE_DIR)/%.c,$(EXAMPLE_OBJ_DIR)/%.o,$(EXAMPLE_SOURCES))
EXAMPLE_SHIM := $(EXAMPLE_OBJ_DIR)/_shim.o
EXAMPLE_LIBRARY_OBJECTS := $(filter-out %/tests/harness/src/test_parallel.o,$(TEST_PARALLEL_FAST_OBJS))

# Example objects are private to this epoch and never alter the verified root
# object tree. Compile to temporary files so interruption cannot publish partial
# objects or dependency files.
$(EXAMPLE_OBJ_DIR)/%.o: $(EXAMPLE_DIR)/%.c | $(TEST_PARALLEL_FAST_CANDIDATE)
	@mkdir -p $(dir $@)
	@set -eu; o="$$(mktemp "$@.tmp.XXXXXX")"; d="$$(mktemp "$@.dep.XXXXXX")"; \
	trap 'rm -f "$$o" "$$d"' EXIT HUP INT TERM; \
	$(CC) $(TEST_FAST_CFLAGS) -MMD -MP -MF "$$d" -MT "$@" -c "$<" -o "$$o"; \
	mv -f "$$d" "$(@:.o=.d)"; mv -f "$$o" "$@"; trap - EXIT HUP INT TERM

.SECONDARY: $(EXAMPLE_OBJECTS) $(EXAMPLE_SHIM)
-include $(EXAMPLE_OBJECTS:.o=.d) $(EXAMPLE_SHIM:.o=.d)

.PHONY: examples-all examples-run examples-clean
examples-all: $(EXAMPLE_BINS)
	@printf '\nBuilt %s teaching examples. Run one with make -j8 -C docs/examples run-NAME.\n' '$(words $(EXAMPLE_NAMES))'
	@for n in $(EXAMPLE_NAMES); do printf '  %s\n' "$$n"; done

$(EXAMPLE_BIN_DIR)/%: $(EXAMPLE_OBJ_DIR)/%.o $(EXAMPLE_SHIM) $(TEST_PARALLEL_FAST_CANDIDATE)
	@mkdir -p $(EXAMPLE_BIN_DIR) $(EXAMPLE_RESPONSE_DIR)
	$(if $(ZCL_MAKE_NO_EXEC),,$(file >$(EXAMPLE_RESPONSE_DIR)/$*.objects.rsp,$(EXAMPLE_OBJ_DIR)/$*.o $(EXAMPLE_SHIM) $(EXAMPLE_LIBRARY_OBJECTS)))
	$(CC) $(TEST_FAST_CFLAGS) $(TEST_FAST_LDFLAGS) -o $@ @$(EXAMPLE_RESPONSE_DIR)/$*.objects.rsp $(TOR_LIBS) $(LIBS) $(GTK_LIBS) $(WEBKIT_LIBS)

examples-run: examples-all
	@set -e; for b in $(EXAMPLE_BINS); do \
	  printf '\n=== running %s ===\n' "$$b"; \
	  if ! ./$$b; then printf 'FAILED: %s\n' "$$b" >&2; exit 1; fi; \
	done
	@printf 'All %s examples ran successfully.\n' '$(words $(EXAMPLE_NAMES))'

examples-run-%: $(EXAMPLE_BIN_DIR)/%
	@./$<

examples-clean:
	rm -rf $(EXAMPLE_BIN_DIR) $(EXAMPLE_DIR)/obj
endif
endif
