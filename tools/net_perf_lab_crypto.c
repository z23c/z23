/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: time verified AEAD records and compare their wire framing costs. */
#include "net_perf_lab.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/chacha20poly1305.h"
#include "noise/session_transport.h"
#include "platform/clock.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include "sha3/shake_datagram.h"
#include "sha3/turboshake_wrap.h"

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
    DATAGRAM_TAG = 16,
    PACKET_NUMBER_BYTES = sizeof(uint64_t),
    WRAP_MAX_OVERHEAD = ((MAX_PAYLOAD + SHAKE_WRAP_MAX_PLAINTEXT - 1)
                         / SHAKE_WRAP_MAX_PLAINTEXT) * SHAKE_WRAP_TAG_SIZE,
};

struct crypto_buffers {
    uint8_t plaintext[MAX_PAYLOAD + 1];
    uint8_t decrypted[MAX_PAYLOAD + 1];
    uint8_t ciphertext[MAX_PAYLOAD + WRAP_MAX_OVERHEAD];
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

static void write_nonce(uint8_t nonce[12], uint32_t domain, uint64_t sequence)
{
    zcl_write_u32_le(nonce, domain);
    zcl_write_u64_le(nonce + 4, sequence);
}

static bool seal_record(struct crypto_buffers *buffers, struct session_transport *transport, unsigned payload,
                        uint8_t *wire, size_t *wire_bytes)
{
    if (payload == SESSION_MAX_PAYLOAD)
        return session_transport_encrypt(transport, SESSION_CH_DATA,
            buffers->plaintext + 1, payload, wire, wire_bytes);

    /* The payload-size domain keeps these records separate from the
     * session transport's zero-prefixed nonces under the same fixture key. */
    uint8_t nonce[12];
    write_nonce(nonce, payload, transport->send_n++);
    unsigned length = payload + 1 + POLY1305_TAG_SIZE;
    const uint8_t aad[7] = {0, 0, 0, 0, (uint8_t)length, (uint8_t)(length >> 8), 0};
    memcpy(wire, aad + 4, SESSION_FRAME_LEN_BYTES);
    *wire_bytes = payload + RECORD_OVERHEAD;
    return chacha20poly1305_encrypt(buffers->plaintext, payload + 1, aad, sizeof(aad),
        nonce, transport->send_key, wire + SESSION_FRAME_LEN_BYTES);
}

static bool open_record(struct crypto_buffers *buffers, struct session_transport *transport,
                        unsigned payload, size_t wire_bytes)
{
    if (payload == SESSION_MAX_PAYLOAD) {
        enum session_channel channel;
        size_t opened;
        return session_transport_decrypt(transport, &channel, buffers->ciphertext,
                   wire_bytes, buffers->decrypted + 1, &opened)
            && opened == payload && channel == SESSION_CH_DATA;
    }

    uint8_t nonce[12];
    write_nonce(nonce, payload, transport->recv_n++);
    uint8_t aad[7] = {0};
    memcpy(aad + 4, buffers->ciphertext, SESSION_FRAME_LEN_BYTES);
    return chacha20poly1305_decrypt(buffers->ciphertext + SESSION_FRAME_LEN_BYTES,
        wire_bytes - SESSION_FRAME_LEN_BYTES, aad, sizeof(aad), nonce, transport->recv_key,
        buffers->decrypted);
}

static bool verify_record(struct crypto_buffers *buffers, struct session_transport *transport,
                          unsigned payload, bool reject_tamper)
{
    size_t wire_bytes;
    unsigned offset = payload == SESSION_MAX_PAYLOAD ? 1u : 0u;
    if (!seal_record(buffers, transport, payload, buffers->ciphertext, &wire_bytes)
        || wire_bytes != payload + RECORD_OVERHEAD)
        return false;
    if (reject_tamper) {
        struct session_transport trial = *transport;
        buffers->ciphertext[wire_bytes - 1] ^= 1u;
        bool rejected = !open_record(buffers, &trial, payload, wire_bytes);
        buffers->ciphertext[wire_bytes - 1] ^= 1u;
        session_transport_cleanse(&trial);
        if (!rejected)
            return false;
    }
    return open_record(buffers, transport, payload, wire_bytes)
        && memcmp(buffers->plaintext + offset, buffers->decrypted + offset, payload + 1 - offset) == 0;
}

static bool benchmark_record(struct crypto_buffers *buffers, struct session_transport *transport, unsigned iterations,
                             bool measure, struct net_lab_crypto_row *row)
{
    unsigned payload = row->payload_bytes;
    if (!verify_record(buffers, transport, payload, true))
        return false;

    bool cycles = measure && has_cycle_counter();
    int64_t start_ns = measure ? clock_now_monotonic_ns() : 0;
    if (measure && start_ns <= 0)
        return false;
    uint64_t start_cycles = cycle_counter(cycles);
    for (unsigned i = 0; i < iterations; i++) {
        if (!verify_record(buffers, transport, payload, false))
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
    uint8_t key[32];
    bool ok = rng_host_fill(key, sizeof(key));
    for (size_t i = 0; i < NET_LAB_CRYPTO_ROWS && ok; i++) {
        struct session_transport transport;
        session_transport_init(&transport, key, key);
        rows[i] = (struct net_lab_crypto_row){.payload_bytes = payloads[i]};
        ok = benchmark_record(buffers, &transport, iterations, measure, &rows[i]);
        session_transport_cleanse(&transport);
    }
    memory_cleanse(key, sizeof(key));
    free(buffers);
    return ok;
}

enum aead_kind { CHACHA, SHAKE_WRAP, TURBO_WRAP, SHAKE_DATAGRAM, TURBO_DATAGRAM };

struct aead_suite {
    const char *name;
    unsigned rounds;
    unsigned max_record;
    unsigned tag_bytes;
    unsigned prefix_bytes;
};

static const struct aead_suite aead_suites[NET_LAB_AEAD_SUITES] = {
    [CHACHA] = {"chacha20_poly1305", 20, MAX_PAYLOAD, POLY1305_TAG_SIZE, 0},
    [SHAKE_WRAP] = {"shake256_wrap", 24, SHAKE_WRAP_MAX_PLAINTEXT, SHAKE_WRAP_TAG_SIZE, 0},
    [TURBO_WRAP] = {"turboshake256_wrap", 12, SHAKE_WRAP_MAX_PLAINTEXT, SHAKE_WRAP_TAG_SIZE, 0},
    [SHAKE_DATAGRAM] = {"shake256_dgram_aead", 24, SHAKE_DATAGRAM_MAX_PAYLOAD,
                        DATAGRAM_TAG, PACKET_NUMBER_BYTES},
    [TURBO_DATAGRAM] = {"turboshake256_dgram_aead", 12, SHAKE_DATAGRAM_MAX_PAYLOAD,
                        DATAGRAM_TAG, PACKET_NUMBER_BYTES},
};

union wrap_state {
    struct shake_wrap_state shake;
    struct turboshake_wrap_state turbo;
};

struct aead_stream {
    union wrap_state wrap;
    uint8_t key[32];
    uint8_t ad[7];
    uint64_t packet;
};

struct aead_record {
    const uint8_t *plain;
    uint8_t *opened;
    uint8_t *wire;
    size_t payload;
};

static bool run_datagram(enum aead_kind kind, bool opening, const struct aead_stream *stream,
                         const struct aead_record *record)
{
    uint8_t *cipher = record->wire + PACKET_NUMBER_BYTES;
    size_t cipher_bytes = record->payload + DATAGRAM_TAG;
    if (opening) {
        typeof(&shake_datagram_open) open =
            kind == SHAKE_DATAGRAM ? shake_datagram_open : turboshake_datagram_open;
        return open(stream->key, zcl_read_u64_le(record->wire), stream->ad, sizeof(stream->ad),
                    cipher, cipher_bytes, record->opened, record->payload, DATAGRAM_TAG);
    }
    typeof(&shake_datagram_seal) seal =
        kind == SHAKE_DATAGRAM ? shake_datagram_seal : turboshake_datagram_seal;
    zcl_write_u64_le(record->wire, stream->packet);
    return seal(stream->key, stream->packet, stream->ad, sizeof(stream->ad), record->plain,
                record->payload, cipher, cipher_bytes, DATAGRAM_TAG);
}

static bool run_record(enum aead_kind kind, bool opening, struct aead_stream *stream,
                       const struct aead_record *record)
{
    const size_t n = record->payload;
    const size_t wire = n + aead_suites[kind].tag_bytes;
    switch (kind) {
    case CHACHA: {
        uint8_t nonce[12];
        write_nonce(nonce, kind, stream->packet);
        return opening
            ? chacha20poly1305_decrypt(record->wire, wire, stream->ad, sizeof(stream->ad),
                                       nonce, stream->key, record->opened)
            : chacha20poly1305_encrypt(record->plain, n, stream->ad, sizeof(stream->ad),
                                       nonce, stream->key, record->wire);
    }
    case SHAKE_WRAP:
        return opening
            ? shake_wrap_open(&stream->wrap.shake, stream->ad, sizeof(stream->ad), record->wire, wire,
                              record->opened, n)
            : shake_wrap_seal(&stream->wrap.shake, stream->ad, sizeof(stream->ad), record->plain, n,
                              record->wire, wire);
    case TURBO_WRAP:
        return opening
            ? turboshake_wrap_open(&stream->wrap.turbo, stream->ad, sizeof(stream->ad), record->wire, wire,
                                   record->opened, n)
            : turboshake_wrap_seal(&stream->wrap.turbo, stream->ad, sizeof(stream->ad), record->plain, n,
                                   record->wire, wire);
    default:
        return run_datagram(kind, opening, stream, record);
    }
}

static bool run_payload(struct crypto_buffers *buffers, enum aead_kind kind,
                        unsigned payload, bool opening, struct aead_stream *stream)
{
    const struct aead_suite *suite = &aead_suites[kind];
    struct aead_record record = {
        .plain = buffers->plaintext, .opened = buffers->decrypted, .wire = buffers->ciphertext,
    };
    bool ok = true;
    for (unsigned remaining = payload; remaining && ok; remaining -= (unsigned)record.payload) {
        record.payload = net_lab_min(remaining, suite->max_record);
        ok = run_record(kind, opening, stream, &record);
        record.plain += record.payload;
        record.opened += record.payload;
        record.wire += record.payload + suite->tag_bytes + suite->prefix_bytes;
        stream->packet++;
    }
    return ok;
}

/* Replay the already sealed payload with its exact starting counter and
 * duplex state. Each open advances only its private receiver copy. */
static bool open_payload(struct crypto_buffers *buffers, enum aead_kind kind,
                         unsigned payload, const struct aead_stream *receiver)
{
    struct aead_stream trial = *receiver;
    bool ok = run_payload(buffers, kind, payload, true, &trial);
    memory_cleanse(&trial, sizeof(trial));
    return ok;
}

static bool reject_flip(struct crypto_buffers *buffers, enum aead_kind kind,
                        unsigned payload, unsigned offset, const struct aead_stream *receiver)
{
    buffers->ciphertext[offset] ^= 1u;
    bool rejected = !open_payload(buffers, kind, payload, receiver);
    buffers->ciphertext[offset] ^= 1u;
    return rejected;
}

static bool verify_payload(struct crypto_buffers *buffers, enum aead_kind kind,
                           const struct net_lab_aead_row *row, struct aead_stream *sender,
                           const struct aead_stream *receiver)
{
    const unsigned n = row->payload_bytes;
    /* Poison the output so a no-op open cannot reuse plaintext from another row. */
    memset(buffers->decrypted, 0xa5, n);
    return run_payload(buffers, kind, n, false, sender)
        && open_payload(buffers, kind, n, receiver)
        && memcmp(buffers->plaintext, buffers->decrypted, n) == 0
        && reject_flip(buffers, kind, n, aead_suites[kind].prefix_bytes, receiver)
        && reject_flip(buffers, kind, n, n + row->wire_overhead_bytes - 1, receiver);
}

static bool time_payload(struct crypto_buffers *buffers, enum aead_kind kind, unsigned payload,
                         unsigned iterations, bool opening, bool cycles, struct aead_stream *stream,
                         struct net_lab_aead_rate *rate)
{
    int64_t start_ns = clock_now_monotonic_ns();
    if (start_ns <= 0)
        return false;
    uint64_t start_cycles = cycle_counter(cycles);
    for (unsigned i = 0; i < iterations; i++) {
        bool ok = opening ? open_payload(buffers, kind, payload, stream)
                          : run_payload(buffers, kind, payload, false, stream);
        if (!ok)
            return false;
    }
    uint64_t end_cycles = cycle_counter(cycles);
    int64_t end_ns = clock_now_monotonic_ns();
    if (end_ns <= start_ns)
        return false;
    double bytes = (double)payload * iterations;
    rate->mib_s = bytes * 1e9 / ((double)(end_ns - start_ns) * NET_LAB_MIB);
    if (cycles && end_cycles > start_cycles)
        rate->cycles_per_byte = (double)(end_cycles - start_cycles) / bytes;
    return true;
}

static const char *execution_backend(enum aead_kind kind, const char *simd_backend)
{
    if (!simd_backend)
        return NULL;
    /* Full-round Wrap uses sha3_keccakf_scalar directly. The other scalar-width
     * APIs use permute_single, which only accelerates Arm SHA3. */
    if (kind != SHAKE_WRAP && strcmp(simd_backend, "armsha3-x2") == 0)
        return simd_backend;
    return "scalar";
}

static bool benchmark_payload(struct crypto_buffers *buffers, enum aead_kind kind, unsigned iterations,
                              bool measure, bool cycles, struct aead_stream *sender,
                              struct net_lab_aead_row *row)
{
    unsigned n = row->payload_bytes;
    /* The first record binds a distinct suite and payload size to each Wrap stream. */
    zcl_write_u16_le(sender->ad + 5, (uint16_t)n);
    if (kind == SHAKE_WRAP && !shake_wrap_init(&sender->wrap.shake, sender->key))
        return false;
    if (kind == TURBO_WRAP && !turboshake_wrap_init(&sender->wrap.turbo, sender->key))
        return false;

    struct aead_stream receiver = *sender;
    /* Time opens on the verified fixture before timed sealing overwrites it.
     * The sender continues from the self-test across all timed payloads. */
    bool ok = verify_payload(buffers, kind, row, sender, &receiver)
        && (!measure ||
            (time_payload(buffers, kind, n, iterations, true, cycles, &receiver, &row->open)
             && time_payload(buffers, kind, n, iterations, false, cycles, sender, &row->seal)));
    memory_cleanse(&receiver, sizeof(receiver));
    return ok;
}

static bool benchmark_suite(struct crypto_buffers *buffers, enum aead_kind kind, unsigned iterations,
                            bool measure, bool cycles, struct aead_stream *sender,
                            struct net_lab_aead_row *rows)
{
    if (!rng_host_fill(sender->key, sizeof(sender->key)))
        return false;
    sender->ad[4] = (uint8_t)kind;
    const struct aead_suite *suite = &aead_suites[kind];
    const unsigned payloads[NET_LAB_AEAD_PAYLOADS] = {64, 1200, 16383, MAX_PAYLOAD};
    const char *backend = kind == CHACHA ? NULL : keccak_simd_active_backend();
    const char *margin = kind == CHACHA ? "baseline" : (suite->rounds == 24 ? "full-round" : "reduced-round");
    for (unsigned i = 0; i < NET_LAB_AEAD_PAYLOADS; i++) {
        const unsigned n = payloads[i];
        const unsigned records = (n + suite->max_record - 1) / suite->max_record;
        rows[i] = (struct net_lab_aead_row){
            .suite = suite->name, .rounds = suite->rounds, .security_margin = margin,
            .keccak_backend = backend, .keccak_execution_backend = execution_backend(kind, backend),
            .payload_bytes = n, .records_per_payload = records,
            .wire_overhead_bytes = records * (suite->tag_bytes + suite->prefix_bytes),
        };
        if (!benchmark_payload(buffers, kind, iterations, measure, cycles, sender, &rows[i]))
            return false;
    }
    return true;
}

bool net_lab_aead(unsigned iterations, bool measure, struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS])
{
    if (!iterations)
        return false;
    struct crypto_buffers *buffers = zcl_calloc(1, sizeof(*buffers), "net_perf_lab AEAD buffers");
    if (!buffers)
        return false;
    for (unsigned i = 0; i < MAX_PAYLOAD; i++)
        buffers->plaintext[i] = (uint8_t)(i ^ (i >> 8));

    bool cycles = measure && has_cycle_counter();
    bool ok = true;
    struct aead_stream sender = {.ad = {0x5a, 0x32, 0x33, 1}};
    for (unsigned i = 0; i < NET_LAB_AEAD_SUITES && ok; i++)
        ok = benchmark_suite(buffers, (enum aead_kind)i, iterations, measure, cycles, &sender,
                             rows + i * NET_LAB_AEAD_PAYLOADS);
    memory_cleanse(&sender, sizeof(sender));
    free(buffers);
    return ok;
}

static void aead_json_cycles(FILE *stream, double cycles)
{
    if (cycles > 0)
        fprintf(stream, "%.6f", cycles);
    else
        fputs("null", stream);
}

static void aead_json_backend(FILE *stream, const char *backend)
{
    if (backend)
        fprintf(stream, "\"%s\"", backend);
    else
        fputs("null", stream);
}

void net_lab_aead_json(FILE *stream, const struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS])
{
    fputc('[', stream);
    for (unsigned i = 0; i < NET_LAB_AEAD_ROWS; i++) {
        const struct net_lab_aead_row *row = &rows[i];
        fprintf(stream, "%s{\"suite\":\"%s\",\"payload_bytes\":%u,\"records_per_payload\":%u,"
                "\"wire_overhead_bytes\":%u,\"rounds\":%u,\"security_margin\":\"%s\","
                "\"seal_mib_s\":%.6f,\"open_mib_s\":%.6f,\"cycles_per_byte_seal\":",
                i ? "," : "", row->suite, row->payload_bytes, row->records_per_payload,
                row->wire_overhead_bytes, row->rounds, row->security_margin, row->seal.mib_s,
                row->open.mib_s);
        aead_json_cycles(stream, row->seal.cycles_per_byte);
        fputs(",\"cycles_per_byte_open\":", stream);
        aead_json_cycles(stream, row->open.cycles_per_byte);
        fputs(",\"keccak_backend\":", stream);
        aead_json_backend(stream, row->keccak_backend);
        fputs(",\"keccak_execution_backend\":", stream);
        aead_json_backend(stream, row->keccak_execution_backend);
        fputc('}', stream);
    }
    fputc(']', stream);
}
