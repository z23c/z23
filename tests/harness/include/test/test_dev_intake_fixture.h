/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: share the dev intake fixture with public contrib cases. */
#ifndef ZCL_TEST_DEV_INTAKE_FIXTURE_H
#define ZCL_TEST_DEV_INTAKE_FIXTURE_H

#include "test/test_dev_batch_fixture.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct di {
    struct dbf f;
    char bdir[800], allow[900], posts[900];
    uint8_t seed[32], pk[32];
    char pkhex[65];
    char ids[12][65];
};

struct di_spec {
    int slot;
    uint64_t at;
    const char *text, *receipt;
    bool omit_receipt, flip;
    uint8_t kind;
    const char *agent;
    const char *ref;
    const uint8_t *seed, *pk;
    const char *room, *scope, *slug, *title;
};

static bool di_bundle(struct di *d, const char *lane, const char *file,
                      const char *text, char sha[65]);
static void di_signer(uint8_t seed[32], uint8_t pk[32], unsigned char tag);
static void di_post_s(struct di *d, struct json_value *arr, const struct di_spec *sp);
static bool di_write_posts(struct di *d, const struct json_value *arr);
static void di_env_on(const struct di *d);
static void di_env_off(void);
static void di_run(struct di *d, bool commit, struct zcl_command_reply *reply,
                   char *dump, size_t cap);

#endif
