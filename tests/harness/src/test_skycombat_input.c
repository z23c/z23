/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: exercise actual joystick controller lifecycle with no device effects. */
#include "test/test_core.h"
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include "sky_combat/controllers/input_controller_fast.h"
#ifdef __linux__
#include <linux/joystick.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#endif
static unsigned opens,closes,reads,ioctls;
#ifdef __linux__
static int fixture_fd=-1;
static bool fail_malloc,emit_event;
static int16_t fixture_event_value=16384;
static void *fixture_malloc(size_t size) { return fail_malloc ? NULL : malloc(size); }
static int fixture_open(const char *path,int flags,...) {
    assert(!strcmp(path,"/dev/input/js0")); assert(flags==(O_RDONLY|O_NONBLOCK)); ++opens;
    if(fixture_fd<0) errno=ENOENT;
    return fixture_fd;
}
static int fixture_close(int fd) { assert(fd==fixture_fd); ++closes; return 0; }
static int fixture_ioctl(int fd,unsigned long request,...) {
    assert(fd==fixture_fd); ++ioctls; va_list args; va_start(args,request); void *out=va_arg(args,void *); va_end(args);
    if(request==JSIOCGNAME(128)) strcpy(out,"ASTRO C40 consenting fixture");
    else { assert(request==JSIOCGAXES); *(unsigned char *)out=8; }
    return 0;
}
static ssize_t fixture_read(int fd,void *out,size_t size) {
    assert(fd==fixture_fd && size>=sizeof(struct js_event)); ++reads;
    if(emit_event) {
        struct js_event event={.type=JS_EVENT_AXIS,.number=0,.value=fixture_event_value};
        memcpy(out,&event,sizeof(event)); emit_event=false; return (ssize_t)sizeof(event);
    }
    errno=EAGAIN; return -1;
}
#define open fixture_open
#define close fixture_close
#define ioctl fixture_ioctl
#define read fixture_read
#define malloc fixture_malloc
#else
/* Off Linux, count and refuse any accidental device call without effects. */
#define open(...) (++opens, -1)
#define close(...) (++closes, 0)
#define read(...) (++reads, -1)
#define ioctl(...) (++ioctls, -1)
#endif
/* Entire actual owned controller, not extracted functions or a replacement. */
#include "../../../apps/skycombat/src/models/input_model_fast.c"
#include "../../../apps/skycombat/src/controllers/input_controller_fast.c"
#undef open
#undef close
#undef ioctl
#undef read
#undef malloc
/* Exercise the owned pilot module through the existing harness build. */
#include "../../../apps/skycombat/src/fly_pilot_input.c"

static int test_fly_pilot_words(void)
{
    int failures = 0;
    TEST("Flyover pilot words pin axes, held controls and edges") {
        const struct {
            struct fly_pilot_controls controls;
            znetplay_input_t word;
        } vectors[] = {
            {{0}, UINT64_C(0)},
            {{-1.0f, 1.0f, 0, 0}, UINT64_C(0x000000007fff8001)},
            {{2.0f, -2.0f, 0, 0}, UINT64_C(0x0000000080017fff)},
            {{0.5f, -0.5f, FLY_PILOT_THROTTLE, 0}, UINT64_C(0x00010000c0004000)},
            {{0, 0, FLY_PILOT_THROTTLE, FLY_PILOT_BOOST}, UINT64_C(0x0101000000000000)},
            {{0, 0, FLY_PILOT_GUNS, FLY_PILOT_MISSILE | FLY_PILOT_ROLL_LEFT |
                                    FLY_PILOT_ROLL_RIGHT}, UINT64_C(0x0e02000000000000)},
        };
        for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
            znetplay_input_t word = UINT64_MAX;
            struct fly_pilot_controls decoded;
            ASSERT_EQ(fly_pilot_pack(&vectors[i].controls, &word), FLY_OK);
            ASSERT_EQ(word, vectors[i].word);
            ASSERT_EQ(fly_pilot_unpack(word, &decoded), FLY_OK);
            ASSERT_EQ(decoded.held, vectors[i].controls.held);
            ASSERT_EQ(decoded.edges, vectors[i].controls.edges);
            ASSERT_EQ(fly_pilot_pack(&decoded, &word), FLY_OK);
            ASSERT_EQ(word, vectors[i].word);
        }
        ASSERT_EQ(fly_pilot_predict(UINT64_C(0x01010000c0004000)),
                  UINT64_C(0x00010000c0004000));
        PASS();
    }
    _test_next:;
    return failures;
}

static int test_fly_pilot_invalid(void)
{
    int failures = 0;
    TEST("Flyover rejects nonfinite axes and reserved input before changing output") {
        const struct fly_pilot_controls invalid[] = {
            {.lateral = NAN}, {.vertical = INFINITY}, {.lateral = -INFINITY},
            {.held = 0x04}, {.edges = 0x10},
        };
        znetplay_input_t word = 47u;
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            ASSERT_EQ(fly_pilot_pack(&invalid[i], &word), FLY_INVALID_INPUT);
            ASSERT_EQ(word, 47u);
        }
        const znetplay_input_t reserved[] = {
            UINT64_C(0x8000), UINT64_C(0x80000000), UINT64_C(1) << 32,
            UINT64_C(1) << 50, UINT64_C(1) << 60,
        };
        struct fly_pilot_controls controls = {.lateral = 0.5f, .edges = FLY_PILOT_BOOST};
        for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); ++i) {
            ASSERT_EQ(fly_pilot_unpack(reserved[i], &controls), FLY_INVALID_INPUT);
            ASSERT(controls.lateral == 0.5f);
            ASSERT_EQ(controls.edges, FLY_PILOT_BOOST);
        }
        struct fly_pilot_history history = {0};
        ASSERT_EQ(fly_pilot_record(&history, 0u, UINT32_MAX, 0), FLY_TICK_EXHAUSTED);
        ASSERT_EQ(fly_pilot_record(&history, 2u, 0u, 0), FLY_STALE_SLOT);
        ASSERT_EQ(fly_pilot_record(&history, 0u, 0u, reserved[0]), FLY_INVALID_INPUT);
        ASSERT_EQ(fly_pilot_record(&history, 0u, 0u, 0), FLY_OK);
        ASSERT_EQ(fly_pilot_record(&history, 0u, 0u, 0), FLY_INVALID_INPUT);
        ASSERT_EQ(fly_pilot_record(&history, 0u, 2u, 0), FLY_INVALID_INPUT);
        ASSERT_EQ(fly_pilot_record(&history, 0u, 1u, 0), FLY_OK);

        struct znetplay_input_bundle bad = {
            .count = 2, .inputs = {{0, 0}, {1, UINT64_C(0x8000)}},
        };
        uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
        size_t len;
        ASSERT_EQ(znetplay_input_bundle_encode(&bad, packet, sizeof(packet), &len), ZNETPLAY_OK);
        struct fly_pilot_delivery cursor = {0};
        struct znetplay_input_bundle output = {.count = 7};
        ASSERT_EQ(fly_pilot_receive(&cursor, 0u, packet, len, &output), FLY_INVALID_INPUT);
        ASSERT_EQ(cursor.next_tick[0], 0u);
        ASSERT_EQ(output.count, 7u);
        PASS();
    }
    _test_next:;
    return failures;
}

static struct fly_pilot_controls fly_tape_controls(uint32_t slot, uint32_t tick)
{
    return (struct fly_pilot_controls){
        .lateral = slot ? 1.0f : -1.0f,
        .vertical = tick % 2u ? 0.5f : -0.5f,
        .held = slot ? FLY_PILOT_GUNS : FLY_PILOT_THROTTLE,
        .edges = tick == 121u + slot ? FLY_PILOT_BOOST : 0u,
    };
}

struct fly_test_packet {
    uint8_t bytes[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
    size_t len;
};

static int test_fly_pilot_tape(void)
{
    int failures = 0;
    TEST("Flyover 600-tick tape preserves both slots and consumes each edge once") {
        struct fly_pilot_history history = {0};
        struct fly_pilot_delivery cursor = {0};
        unsigned boosts[FLY_PILOT_SLOTS] = {0};
        uint32_t replayed[FLY_PILOT_SLOTS] = {0};
        for (uint32_t tick = 0; tick < 600u; tick += 2u) {
            for (uint32_t slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
                struct fly_test_packet packet[2];
                for (uint32_t i = 0; i < 2u; ++i) {
                    struct fly_pilot_controls controls = fly_tape_controls(slot, tick + i);
                    znetplay_input_t word;
                    ASSERT_EQ(fly_pilot_pack(&controls, &word), FLY_OK);
                    ASSERT_EQ(fly_pilot_record(&history, slot, tick + i, word), FLY_OK);
                    uint64_t hash = tick;
                    ASSERT_EQ(fly_pilot_encode(&history, slot, tick, &hash,
                                             packet[i].bytes, sizeof(packet[i].bytes),
                                             &packet[i].len), ZNETPLAY_OK);
                }

                /* Newer, then reordered older, then duplicated newer. */
                const unsigned order[] = {1u, 0u, 1u};
                for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); ++i) {
                    const struct fly_test_packet *delivery = &packet[order[i]];
                    struct znetplay_input_bundle received;
                    ASSERT_EQ(fly_pilot_receive(&cursor, slot, delivery->bytes,
                                               delivery->len, &received), FLY_OK);
                    ASSERT_EQ(received.count, i == 0 ? 2u : 0u);
                    ASSERT_EQ(received.confirmed_tick, tick);
                    ASSERT(received.has_state_hash);
                    ASSERT_EQ(received.state_hash, tick);
                    for (size_t j = 0; j < received.count; ++j) {
                        struct znetplay_tick_input sample = received.inputs[j];
                        ASSERT_EQ(sample.tick, replayed[slot]++);
                        struct fly_pilot_controls expected = fly_tape_controls(slot, sample.tick);
                        znetplay_input_t word;
                        ASSERT_EQ(fly_pilot_pack(&expected, &word), FLY_OK);
                        ASSERT_EQ(sample.input, word);
                        struct fly_pilot_controls played;
                        ASSERT_EQ(fly_pilot_unpack(sample.input, &played), FLY_OK);
                        if (played.edges & FLY_PILOT_BOOST) ++boosts[slot];
                    }
                }
            }
        }
        for (uint32_t slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
            ASSERT_EQ(cursor.next_tick[slot], 600u);
            ASSERT_EQ(replayed[slot], 600u);
            ASSERT_EQ(boosts[slot], 1u);
        }
        PASS();
    }
    _test_next:;
    return failures;
}

static int test_fly_pilot_loss(void)
{
    int failures = 0;
    TEST("Flyover seven lost bundles recover and eight signal a missing tick") {
        struct fly_pilot_history history = {0};
        struct fly_pilot_delivery cursor = {0};
        struct fly_test_packet packet[10];
        for (uint32_t tick = 0; tick < 10u; ++tick) {
            znetplay_input_t word = tick == 1u ? UINT64_C(0x0101000000000000) :
                                               UINT64_C(0x0001000000000000);
            ASSERT_EQ(fly_pilot_record(&history, 0u, tick, word), FLY_OK);
            ASSERT_EQ(fly_pilot_encode(&history, 0u, 0u, NULL,
                                     packet[tick].bytes, sizeof(packet[tick].bytes),
                                     &packet[tick].len), ZNETPLAY_OK);
        }

        struct znetplay_input_bundle received;
        ASSERT_EQ(fly_pilot_receive(&cursor, 0u, packet[0].bytes, packet[0].len, &received), FLY_OK);
        ASSERT_EQ(received.count, 1u);
        struct fly_pilot_delivery seven = cursor;
        ASSERT_EQ(fly_pilot_receive(&seven, 0u, packet[8].bytes, packet[8].len, &received), FLY_OK);
        ASSERT_EQ(received.count, 8u);
        ASSERT_EQ(received.inputs[0].tick, 1u);
        ASSERT_EQ(received.inputs[0].input, UINT64_C(0x0101000000000000));
        ASSERT_EQ(received.inputs[7].tick, 8u);
        ASSERT_EQ(seven.next_tick[0], 9u);

        ASSERT_EQ(fly_pilot_receive(&cursor, 0u, packet[9].bytes, packet[9].len, &received),
                  FLY_PREREQUISITE);
        ASSERT_EQ(cursor.next_tick[0], 1u);
        ASSERT_EQ(cursor.next_tick[1], 0u);
        ASSERT_EQ(received.inputs[0].tick, 1u);
        ASSERT_EQ(received.count, 8u);

        /* The receiver can resume following a checkpoint after missing tick 1. */
        cursor.next_tick[0] = 2u;
        ASSERT_EQ(fly_pilot_receive(&cursor, 0u, packet[9].bytes, packet[9].len, &received), FLY_OK);
        ASSERT_EQ(received.count, 8u);
        ASSERT_EQ(received.inputs[0].tick, 2u);
        ASSERT_EQ(received.inputs[7].tick, 9u);
        ASSERT_EQ(cursor.next_tick[0], 10u);
        PASS();
    }
    _test_next:;
    return failures;
}
int test_skycombat_input(void);
int test_skycombat_input(void) {
    int failures = 0;
    input_controller_fast_t *c=NULL;
    opens=closes=reads=ioctls=0;
#ifdef __linux__
    fixture_fd=-1; fail_malloc=false; emit_event=false; fixture_event_value=16384;
#endif
    input_model_fast_t model,before;
    input_model_fast_init(&model);
#ifndef __linux__
    model.connected=true;
    model.is_astro_c40=true;
#endif
    ASSERT(input_controller_fast_create(NULL)==NULL);
    input_controller_fast_destroy(NULL); input_controller_fast_update(NULL);
    input_controller_fast_set_batching(NULL,true,3);
    c=input_controller_fast_create(&model);
    ASSERT(c != NULL); ASSERT_EQ(c->fd,-1);
    ASSERT(!model.connected); ASSERT(!c->event_buffer); ASSERT(!c->use_event_batching);
#ifndef __linux__
    ASSERT(!model.is_astro_c40);
#endif
    memcpy(&before,&model,sizeof(model)); input_controller_fast_update(c);
    ASSERT(!memcmp(&before,&model,sizeof(model)));
    input_controller_fast_destroy(c); c=NULL;
    ASSERT_EQ(closes,0); ASSERT_EQ(reads,0); ASSERT_EQ(ioctls,0);
#ifdef __linux__
    ASSERT(opens==1);
    fixture_fd=0; c=input_controller_fast_create(&model);
    ASSERT(c != NULL); ASSERT_EQ(c->fd,0);
    ASSERT(model.connected); ASSERT(model.is_astro_c40);
    ASSERT(c->event_buffer != NULL); ASSERT(c->use_event_batching);
    emit_event=true; input_controller_fast_update(c);
    ASSERT_EQ(model.raw.axes[0],16384); ASSERT_EQ(model.frame_count,1); ASSERT(model.connected);
    unsigned reads_before_single=reads;
    input_controller_fast_set_batching(c,false,0);
    fixture_event_value=-16384; emit_event=true; input_controller_fast_update(c);
    ASSERT_EQ(model.raw.axes[0],-16384); ASSERT(reads>reads_before_single);
    ASSERT_EQ(model.frame_count,2); ASSERT(model.connected);
    fail_malloc=true; input_controller_fast_set_batching(c,true,3);
    ASSERT(!c->event_buffer); ASSERT(!c->use_event_batching); ASSERT_EQ(c->buffer_size,0);
    input_controller_fast_destroy(c); c=NULL; ASSERT(closes==1);
    c=input_controller_fast_create(&model);
    ASSERT(c != NULL); ASSERT(model.connected);
    ASSERT(!c->event_buffer); ASSERT(!c->use_event_batching); ASSERT_EQ(c->buffer_size,0);
    input_controller_fast_destroy(c); c=NULL; ASSERT(closes==2);
    puts("PASS whole Linux controller: null/no-device/fd0/batched/single/allocation-refusal lifecycle; intercepted OS device ports only");
#else
    ASSERT(opens==0);
    model.connected=true;
    model.is_astro_c40=true;
    c=input_controller_fast_create(&model); ASSERT(c != NULL); ASSERT_EQ(c->fd,-1);
    ASSERT(!model.connected); ASSERT(!model.is_astro_c40);
    memcpy(&before,&model,sizeof(model));
    c->use_event_batching=true; c->buffer_size=3;
    input_controller_fast_set_batching(c,true,64);
    ASSERT(!c->event_buffer); ASSERT(!c->use_event_batching); ASSERT_EQ(c->buffer_size,0);
    c->use_event_batching=true; c->buffer_size=3;
    input_controller_fast_set_batching(c,false,0);
    ASSERT(!c->event_buffer); ASSERT(!c->use_event_batching); ASSERT_EQ(c->buffer_size,0);
    input_controller_fast_update(c); ASSERT(!memcmp(&before,&model,sizeof(model)));
    model.connected=true; input_controller_fast_update(c); ASSERT(!model.connected);
    /* The fixture intercepts this synthetic descriptor; no stdin is closed. */
    c->fd=0;
    input_controller_fast_destroy(c); c=NULL;
    ASSERT_EQ(opens,0); ASSERT_EQ(reads,0); ASSERT_EQ(ioctls,0); ASSERT_EQ(closes,0);
    puts("PASS whole unsupported-platform controller: null/no-device/inert-update/batching-refusal/stale-connected-refusal/cleanup; zero device ports");
#endif
_test_next:;
    input_controller_fast_destroy(c);
    return failures + test_fly_pilot_words() + test_fly_pilot_invalid() +
           test_fly_pilot_tape() + test_fly_pilot_loss();
}
