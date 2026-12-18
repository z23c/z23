# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0

STRICT = -std=c23 -O2 -Wall -Wextra -Werror -pedantic
SOURCES = src/zf_util.c src/zf_expiry.c src/zf_rate.c src/zf_rpc.c src/zf_http.c src/zf_pow.c
TESTS = tests/faucet_test.c

ifeq ($(OS),Windows_NT)
EXE = .exe
SOCKET_LIBS = -lws2_32
endif

.PHONY: all test clean
all: build/z23-faucet$(EXE) build/z23-faucet-test$(EXE)

build:
	mkdir build

build/z23-faucet$(EXE): src/main.c $(SOURCES) $(TESTS) src/zf.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(STRICT) -Isrc $(LDFLAGS) -o $@ src/main.c $(SOURCES) $(TESTS) $(LDLIBS) $(SOCKET_LIBS)

build/z23-faucet-test$(EXE): $(SOURCES) $(TESTS) src/zf.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(STRICT) -Isrc -DZF_TEST_MAIN $(LDFLAGS) -o $@ $(SOURCES) $(TESTS) $(LDLIBS) $(SOCKET_LIBS)

test: all
	./build/z23-faucet-test$(EXE)
	./build/z23-faucet$(EXE) --self-test

clean:
	$(RM) build/z23-faucet$(EXE) build/z23-faucet-test$(EXE)
