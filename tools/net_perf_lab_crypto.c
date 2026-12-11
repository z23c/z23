/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: time verified AEAD records and compare their wire framing costs. */
#include "net_perf_lab.h"

#include "base/safe_alloc.h"
#include "crypto/chacha20poly1305.h"
#include "noise/session_transport.h"
#include "platform/clock.h"

#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__)
#include <cpuid.h>
#include <x86intrin.h>
#endif

enum {
    MAX_PAYLOAD = 65280,
    FRAME_BYTES = 64 * NET_LAB_KIB,
    RECORD_OVERHEAD = SESSION_FRAME_LEN_BYTES + SESSION_TAG_LEN + 1,
};

struct crypto_buffers {
    uint8_t plaintext[MAX_PAYLOAD + 1];
    uint8_t decrypted[MAX_PAYLOAD + 1];
    uint8_t ciphertext[MAX_PAYLOAD + RECORD_OVERHEAD];
};

static bool has_cycle_counter(void)
{
#if defined(__x86_64__)
    unsigned eax, ebx, ecx, edx;
    /* Invariant TSC reference cycles. Generic ARM virtual timer ticks have
     * a different unit and are left to the monotonic fallback. */
    return __get_cpuid(0x80000007u, &eax, &ebx, &ecx, &edx) && (edx & (1u << 8));
#else
    return false;
#endif
}

static uint64_t cycle_counter(bool enabled)
{
#if defined(__x86_64__)
    if (enabled) {
        _mm_lfence();
        uint64_t cycles = __rdtsc();
        _mm_lfence();
        return cycles;
    }
#else
    (void)enabled;
#endif
    return 0;
}

static bool seal_record(struct crypto_buffers *buffers, unsigned payload,
                        uint8_t *wire, size_t *wire_bytes)
{
    const uint8_t key[32] = {23};
    if (payload == SESSION_MAX_PAYLOAD) {
        struct session_transport transport;
        session_transport_init(&transport, key, key);
        return session_transport_encrypt(&transport, SESSION_CH_DATA,
            buffers->plaintext + 1, payload, wire, wire_bytes);
    }

    /* Standalone record geometry with the same AAD and channel overhead.
     * Nonce zero and a fixed key are local, reproducible benchmark inputs. */
    const uint8_t nonce[12] = {0};
    unsigned length = payload + 1 + POLY1305_TAG_SIZE;
    const uint8_t aad[7] = {0, 0, 0, 0, (uint8_t)length, (uint8_t)(length >> 8), 0};
    memcpy(wire, aad + 4, SESSION_FRAME_LEN_BYTES);
    *wire_bytes = payload + RECORD_OVERHEAD;
    return chacha20poly1305_encrypt(buffers->plaintext, payload + 1, aad, sizeof(aad),
        nonce, key, wire + SESSION_FRAME_LEN_BYTES);
}

static bool open_record(struct crypto_buffers *buffers, unsigned payload, size_t wire_bytes)
{
    const uint8_t key[32] = {23};
    if (payload == SESSION_MAX_PAYLOAD) {
        struct session_transport transport;
        enum session_channel channel;
        size_t opened;
        session_transport_init(&transport, key, key);
        return session_transport_decrypt(&transport, &channel, buffers->ciphertext,
                   wire_bytes, buffers->decrypted + 1, &opened)
            && opened == payload && channel == SESSION_CH_DATA;
    }

    const uint8_t nonce[12] = {0};
    uint8_t aad[7] = {0};
    memcpy(aad + 4, buffers->ciphertext, SESSION_FRAME_LEN_BYTES);
    return chacha20poly1305_decrypt(buffers->ciphertext + SESSION_FRAME_LEN_BYTES,
        wire_bytes - SESSION_FRAME_LEN_BYTES, aad, sizeof(aad), nonce, key,
        buffers->decrypted);
}

static bool verify_record(struct crypto_buffers *buffers, unsigned payload, bool reject_tamper)
{
    size_t wire_bytes;
    unsigned offset = payload == SESSION_MAX_PAYLOAD ? 1u : 0u;
    if (!seal_record(buffers, payload, buffers->ciphertext, &wire_bytes)
        || wire_bytes != payload + RECORD_OVERHEAD
        || !open_record(buffers, payload, wire_bytes)
        || memcmp(buffers->plaintext + offset, buffers->decrypted + offset, payload + 1 - offset) != 0)
        return false;
    if (!reject_tamper)
        return true;
    buffers->ciphertext[wire_bytes - 1] ^= 1u;
    return !open_record(buffers, payload, wire_bytes);
}

static bool benchmark_record(struct crypto_buffers *buffers, unsigned iterations,
                             bool measure, struct net_lab_crypto_row *row)
{
    unsigned payload = row->payload_bytes;
    if (!verify_record(buffers, payload, true))
        return false;

    bool cycles = measure && has_cycle_counter();
    int64_t start_ns = measure ? clock_now_monotonic_ns() : 0;
    if (measure && start_ns <= 0)
        return false;
    uint64_t start_cycles = cycle_counter(cycles);
    for (unsigned i = 0; i < iterations; i++) {
        if (!verify_record(buffers, payload, false))
            return false;
    }
    uint64_t end_cycles = cycle_counter(cycles);
    int64_t end_ns = measure ? clock_now_monotonic_ns() : 0;
    if (measure && (end_ns <= 0 || end_ns <= start_ns))
        return false;

    row->records_per_frame = (FRAME_BYTES + payload - 1) / payload;
    row->overhead_bytes_per_frame = row->records_per_frame * RECORD_OVERHEAD;
    row->verified_iterations = iterations;
    /* Count the payload once for a verified seal/open pair. */
    double bytes = (double)payload * iterations;
    if (measure) {
        row->ns_per_byte = (double)(end_ns - start_ns) / bytes;
        row->mib_per_second = 1e9 / (row->ns_per_byte * NET_LAB_MIB);
    }
    if (cycles && end_cycles > start_cycles) {
        row->cycles_available = true;
        row->cycles_per_byte = (double)(end_cycles - start_cycles) / bytes;
    }
    return true;
}

bool net_lab_crypto(unsigned iterations, bool measure,
                    struct net_lab_crypto_row rows[NET_LAB_CRYPTO_ROWS])
{
    if (!iterations)
        return false;
    struct crypto_buffers *buffers = zcl_calloc(1, sizeof(*buffers), "net_perf_lab crypto buffers");
    if (!buffers)
        return false;
    for (unsigned i = 1; i <= MAX_PAYLOAD; i++)
        buffers->plaintext[i] = (uint8_t)(i ^ (i >> 8));

    const unsigned payloads[NET_LAB_CRYPTO_ROWS] = {SESSION_MAX_PAYLOAD, 4096, 16384, 32768, MAX_PAYLOAD};
    bool ok = true;
    for (size_t i = 0; i < NET_LAB_CRYPTO_ROWS && ok; i++) {
        rows[i] = (struct net_lab_crypto_row){.payload_bytes = payloads[i]};
        ok = benchmark_record(buffers, iterations, measure, &rows[i]);
    }
    free(buffers);
    return ok;
}
