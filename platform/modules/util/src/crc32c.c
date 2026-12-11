/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * crc32c — shared Castagnoli CRC-32C implementation.
 *
 * Lifted verbatim from engine/modules/storage/src/event_log.c, where it had been the
 * only copy in the tree. The LevelDB reader needs the identical function
 * for its record and block trailers, and two independently maintained
 * spellings of a checksum that gates on-disk acceptance is exactly the
 * kind of cloned authority this codebase removes on sight.
 *
 * Hardware tier per ISA, always runtime-gated and self-checked before use:
 * SSE4.2 `_mm_crc32_u*` on x86, Arm C Language Extensions (FEAT_CRC32) on
 * arm64. See util/crc32c.h for the contract.
 */

#include "util/crc32c.h"

#define CRC32C_POLYNOMIAL 0x82f63b78u

static const uint32_t g_crc32c_table[256] = {
    0x00000000u, 0xf26b8303u, 0xe13b70f7u, 0x1350f3f4u, 0xc79a971fu, 0x35f1141cu, 0x26a1e7e8u, 0xd4ca64ebu,
    0x8ad958cfu, 0x78b2dbccu, 0x6be22838u, 0x9989ab3bu, 0x4d43cfd0u, 0xbf284cd3u, 0xac78bf27u, 0x5e133c24u,
    0x105ec76fu, 0xe235446cu, 0xf165b798u, 0x030e349bu, 0xd7c45070u, 0x25afd373u, 0x36ff2087u, 0xc494a384u,
    0x9a879fa0u, 0x68ec1ca3u, 0x7bbcef57u, 0x89d76c54u, 0x5d1d08bfu, 0xaf768bbcu, 0xbc267848u, 0x4e4dfb4bu,
    0x20bd8edeu, 0xd2d60dddu, 0xc186fe29u, 0x33ed7d2au, 0xe72719c1u, 0x154c9ac2u, 0x061c6936u, 0xf477ea35u,
    0xaa64d611u, 0x580f5512u, 0x4b5fa6e6u, 0xb93425e5u, 0x6dfe410eu, 0x9f95c20du, 0x8cc531f9u, 0x7eaeb2fau,
    0x30e349b1u, 0xc288cab2u, 0xd1d83946u, 0x23b3ba45u, 0xf779deaeu, 0x05125dadu, 0x1642ae59u, 0xe4292d5au,
    0xba3a117eu, 0x4851927du, 0x5b016189u, 0xa96ae28au, 0x7da08661u, 0x8fcb0562u, 0x9c9bf696u, 0x6ef07595u,
    0x417b1dbcu, 0xb3109ebfu, 0xa0406d4bu, 0x522bee48u, 0x86e18aa3u, 0x748a09a0u, 0x67dafa54u, 0x95b17957u,
    0xcba24573u, 0x39c9c670u, 0x2a993584u, 0xd8f2b687u, 0x0c38d26cu, 0xfe53516fu, 0xed03a29bu, 0x1f682198u,
    0x5125dad3u, 0xa34e59d0u, 0xb01eaa24u, 0x42752927u, 0x96bf4dccu, 0x64d4cecfu, 0x77843d3bu, 0x85efbe38u,
    0xdbfc821cu, 0x2997011fu, 0x3ac7f2ebu, 0xc8ac71e8u, 0x1c661503u, 0xee0d9600u, 0xfd5d65f4u, 0x0f36e6f7u,
    0x61c69362u, 0x93ad1061u, 0x80fde395u, 0x72966096u, 0xa65c047du, 0x5437877eu, 0x4767748au, 0xb50cf789u,
    0xeb1fcbadu, 0x197448aeu, 0x0a24bb5au, 0xf84f3859u, 0x2c855cb2u, 0xdeeedfb1u, 0xcdbe2c45u, 0x3fd5af46u,
    0x7198540du, 0x83f3d70eu, 0x90a324fau, 0x62c8a7f9u, 0xb602c312u, 0x44694011u, 0x5739b3e5u, 0xa55230e6u,
    0xfb410cc2u, 0x092a8fc1u, 0x1a7a7c35u, 0xe811ff36u, 0x3cdb9bddu, 0xceb018deu, 0xdde0eb2au, 0x2f8b6829u,
    0x82f63b78u, 0x709db87bu, 0x63cd4b8fu, 0x91a6c88cu, 0x456cac67u, 0xb7072f64u, 0xa457dc90u, 0x563c5f93u,
    0x082f63b7u, 0xfa44e0b4u, 0xe9141340u, 0x1b7f9043u, 0xcfb5f4a8u, 0x3dde77abu, 0x2e8e845fu, 0xdce5075cu,
    0x92a8fc17u, 0x60c37f14u, 0x73938ce0u, 0x81f80fe3u, 0x55326b08u, 0xa759e80bu, 0xb4091bffu, 0x466298fcu,
    0x1871a4d8u, 0xea1a27dbu, 0xf94ad42fu, 0x0b21572cu, 0xdfeb33c7u, 0x2d80b0c4u, 0x3ed04330u, 0xccbbc033u,
    0xa24bb5a6u, 0x502036a5u, 0x4370c551u, 0xb11b4652u, 0x65d122b9u, 0x97baa1bau, 0x84ea524eu, 0x7681d14du,
    0x2892ed69u, 0xdaf96e6au, 0xc9a99d9eu, 0x3bc21e9du, 0xef087a76u, 0x1d63f975u, 0x0e330a81u, 0xfc588982u,
    0xb21572c9u, 0x407ef1cau, 0x532e023eu, 0xa145813du, 0x758fe5d6u, 0x87e466d5u, 0x94b49521u, 0x66df1622u,
    0x38cc2a06u, 0xcaa7a905u, 0xd9f75af1u, 0x2b9cd9f2u, 0xff56bd19u, 0x0d3d3e1au, 0x1e6dcdeeu, 0xec064eedu,
    0xc38d26c4u, 0x31e6a5c7u, 0x22b65633u, 0xd0ddd530u, 0x0417b1dbu, 0xf67c32d8u, 0xe52cc12cu, 0x1747422fu,
    0x49547e0bu, 0xbb3ffd08u, 0xa86f0efcu, 0x5a048dffu, 0x8ecee914u, 0x7ca56a17u, 0x6ff599e3u, 0x9d9e1ae0u,
    0xd3d3e1abu, 0x21b862a8u, 0x32e8915cu, 0xc083125fu, 0x144976b4u, 0xe622f5b7u, 0xf5720643u, 0x07198540u,
    0x590ab964u, 0xab613a67u, 0xb831c993u, 0x4a5a4a90u, 0x9e902e7bu, 0x6cfbad78u, 0x7fab5e8cu, 0x8dc0dd8fu,
    0xe330a81au, 0x115b2b19u, 0x020bd8edu, 0xf0605beeu, 0x24aa3f05u, 0xd6c1bc06u, 0xc5914ff2u, 0x37faccf1u,
    0x69e9f0d5u, 0x9b8273d6u, 0x88d28022u, 0x7ab90321u, 0xae7367cau, 0x5c18e4c9u, 0x4f48173du, 0xbd23943eu,
    0xf36e6f75u, 0x0105ec76u, 0x12551f82u, 0xe03e9c81u, 0x34f4f86au, 0xc69f7b69u, 0xd5cf889du, 0x27a40b9eu,
    0x79b737bau, 0x8bdcb4b9u, 0x988c474du, 0x6ae7c44eu, 0xbe2da0a5u, 0x4c4623a6u, 0x5f16d052u, 0xad7d5351u,
};

#ifndef ZCL_CRC32C_PORTABLE_ONLY
#include "base/serialize_le.h"

#include <pthread.h>
#include <stdio.h>

#if defined(__x86_64__) || defined(__i386__)
#include <nmmintrin.h>
#define CRC32C_TARGET __attribute__((target("sse4.2")))
#endif
#if defined(__aarch64__)
#include <arm_acle.h>
#define CRC32C_TARGET __attribute__((target("+crc")))
#if defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif
#endif

static pthread_once_t g_crc32c_once = PTHREAD_ONCE_INIT;
static bool g_crc32c_use_hw = false;

#endif /* !ZCL_CRC32C_PORTABLE_ONLY */

static uint32_t crc32c_extend_sw(uint32_t init_crc, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = ~init_crc;
    for (size_t i = 0; i < len; i++)
        crc = (crc >> 8) ^ g_crc32c_table[(crc ^ p[i]) & 0xffu];
    return ~crc;
}

#ifndef ZCL_CRC32C_PORTABLE_ONLY
#if defined(__x86_64__) || defined(__aarch64__)
enum { CRC32C_SHORT_STRIPE = 256, CRC32C_LONG_STRIPE = 1024 };

/* Column i is the raw CRC of a 1u << i register advanced over zero bytes.
 * Each byte advances the reflected Castagnoli LFSR eight times. */
static const uint32_t g_crc32c_shift_short[32] = {
    0xdcb17aa4u, 0xbc8e83b9u, 0x7cf17183u, 0xf9e2e306u,
    0xf629b0fdu, 0xe9bf170bu, 0xd69258e7u, 0xa8c8c73fu,
    0x547df88fu, 0xa8fbf11eu, 0x541b94cdu, 0xa837299au,
    0x558225c5u, 0xab044b8au, 0x53e4e1e5u, 0xa7c9c3cau,
    0x4a7ff165u, 0x94ffe2cau, 0x2c13b365u, 0x582766cau,
    0xb04ecd94u, 0x6571edd9u, 0xcae3dbb2u, 0x902bc195u,
    0x25bbf5dbu, 0x4b77ebb6u, 0x96efd76cu, 0x2833d829u,
    0x5067b052u, 0xa0cf60a4u, 0x4472b7b9u, 0x88e56f72u,
};

static const uint32_t g_crc32c_shift_long[32] = {
    0xfe314258u, 0xf98ef241u, 0xf6f19273u, 0xe80f5217u,
    0xd5f2d2dfu, 0xae09d34fu, 0x59ffd06fu, 0xb3ffa0deu,
    0x6213374du, 0xc4266e9au, 0x8da0abc5u, 0x1ead217bu,
    0x3d5a42f6u, 0x7ab485ecu, 0xf5690bd8u, 0xef3e6141u,
    0xdb90b473u, 0xb2cd1e17u, 0x60764adfu, 0xc0ec95beu,
    0x84355d8du, 0x0d86cdebu, 0x1b0d9bd6u, 0x361b37acu,
    0x6c366f58u, 0xd86cdeb0u, 0xb535cb91u, 0x6f87e1d3u,
    0xdf0fc3a6u, 0xbbf3f1bdu, 0x720b958bu, 0xe4172b16u,
};

static const uint32_t g_crc32c_shift_double_long[32] = {
    0xf7506984u, 0xeb4ca5f9u, 0xd3753d03u, 0xa3060cf7u,
    0x43e06f1fu, 0x87c0de3eu, 0x0a6dca8du, 0x14db951au,
    0x29b72a34u, 0x536e5468u, 0xa6dca8d0u, 0x48552751u,
    0x90aa4ea2u, 0x24b8ebb5u, 0x4971d76au, 0x92e3aed4u,
    0x202b2b59u, 0x405656b2u, 0x80acad64u, 0x04b52c39u,
    0x096a5872u, 0x12d4b0e4u, 0x25a961c8u, 0x4b52c390u,
    0x96a58720u, 0x28a778b1u, 0x514ef162u, 0xa29de2c4u,
    0x40d7b379u, 0x81af66f2u, 0x06b2bb15u, 0x0d65762au,
};

typedef uint32_t crc32c_shift_table[4][256];
static crc32c_shift_table g_crc32c_short;
static crc32c_shift_table g_crc32c_long;
static crc32c_shift_table g_crc32c_double_long;

/* Expand the matrix into byte lookups once, outside the checksum hot path. */
static void crc32c_shift_table_init(crc32c_shift_table table,
                                  const uint32_t matrix[32])
{
    for (unsigned byte = 0; byte < 4; byte++) {
        for (unsigned bit = 0; bit < 8; bit++) {
            unsigned span = 1u << bit;
            uint32_t column = matrix[8 * byte + bit];
            for (unsigned i = 0; i < span; i++)
                table[byte][span + i] = table[byte][i] ^ column;
        }
    }
}

static inline uint32_t crc32c_shift(const crc32c_shift_table table, uint32_t crc)
{
    uint8_t bytes[4];
    zcl_write_u32_le(bytes, crc);
    return table[0][bytes[0]] ^ table[1][bytes[1]] ^
           table[2][bytes[2]] ^ table[3][bytes[3]];
}

static bool crc32c_shift_check(const uint32_t matrix[32], uint32_t anchor)
{
    if (matrix[0] != anchor)
        return false;

    /* The byte shift commutes with a one-bit step. The reflected step is
     * invertible, and maps basis bit i to basis bit i-1 for i > 0. The
     * software anchor therefore fixes every column without 32 full passes. */
    for (unsigned i = 1; i < 32; i++) {
        uint32_t column = matrix[i];
        uint32_t stepped = (column >> 1) ^ (CRC32C_POLYNOMIAL & (0u - (column & 1u)));
        if (stepped != matrix[i - 1])
            return false;
    }
    return true;
}

#if defined(__x86_64__)
typedef uint64_t crc32c_word_state; /* Match the input/output width of crc32q. */
#else
typedef uint32_t crc32c_word_state;
#endif

CRC32C_TARGET
static inline crc32c_word_state crc32c_hw_word(crc32c_word_state crc, const uint8_t *p)
{
    uint64_t word = zcl_read_u64_le(p);
#if defined(__aarch64__)
    return __crc32cd(crc, word);
#else
    return _mm_crc32_u64(crc, word);
#endif
}

CRC32C_TARGET
static inline uint32_t crc32c_hw_stripe3(uint32_t crc, const uint8_t *p,
                                       size_t stripe)
{
    crc32c_word_state c0 = crc, c1 = 0, c2 = 0;
    for (size_t i = 0; i < stripe; i += 8) {
        c0 = crc32c_hw_word(c0, p + i);
        c1 = crc32c_hw_word(c1, p + stripe + i);
        c2 = crc32c_hw_word(c2, p + 2 * stripe + i);
    }

    /* The zero-seeded lanes contribute linearly in concatenation order. */
    if (stripe == CRC32C_LONG_STRIPE)
        return crc32c_shift(g_crc32c_double_long, (uint32_t)c0) ^
               crc32c_shift(g_crc32c_long, (uint32_t)c1) ^ (uint32_t)c2;
    uint32_t first_two = crc32c_shift(g_crc32c_short, (uint32_t)c0) ^ (uint32_t)c1;
    return crc32c_shift(g_crc32c_short, first_two) ^ (uint32_t)c2;
}
#endif

#ifdef CRC32C_TARGET
CRC32C_TARGET
static inline uint32_t crc32c_hw_byte(uint32_t crc, uint8_t byte)
{
#if defined(__aarch64__)
    return __crc32cb(crc, byte);
#else
    return _mm_crc32_u8(crc, byte);
#endif
}

CRC32C_TARGET
static uint32_t crc32c_hw_tail(uint32_t crc, const uint8_t *p, size_t len)
{
#if defined(__x86_64__) || defined(__aarch64__)
    while (len >= 8) {
        crc = (uint32_t)crc32c_hw_word(crc, p);
        p += 8;
        len -= 8;
    }
#endif
#if defined(__i386__)
    while (len >= 4) {
        crc = _mm_crc32_u32(crc, zcl_read_u32_le(p));
        p += 4;
        len -= 4;
    }
#elif defined(__aarch64__)
    if (len >= 4) {
        crc = __crc32cw(crc, zcl_read_u32_le(p));
        p += 4;
        len -= 4;
    }
#endif
    while (len != 0) {
        crc = crc32c_hw_byte(crc, *p++);
        len--;
    }
    return crc;
}

CRC32C_TARGET
static uint32_t crc32c_hw_extend(uint32_t init_crc, const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t crc = ~init_crc;
#if defined(__x86_64__) || defined(__aarch64__)
    if (len >= 8) {
        while (((uintptr_t)p & 7u) != 0) {
            crc = crc32c_hw_byte(crc, *p++);
            len--;
        }
    }
    while (len >= 3 * CRC32C_LONG_STRIPE) {
        crc = crc32c_hw_stripe3(crc, p, CRC32C_LONG_STRIPE);
        p += 3 * CRC32C_LONG_STRIPE;
        len -= 3 * CRC32C_LONG_STRIPE;
    }
    while (len >= 3 * CRC32C_SHORT_STRIPE) {
        crc = crc32c_hw_stripe3(crc, p, CRC32C_SHORT_STRIPE);
        p += 3 * CRC32C_SHORT_STRIPE;
        len -= 3 * CRC32C_SHORT_STRIPE;
    }
#endif
    return ~crc32c_hw_tail(crc, p, len);
}
#endif

#if defined(__aarch64__)
/* Use the OS feature report before executing any CRC instructions. */
static bool crc32c_arm_feat_crc32_present(void)
{
#if defined(__APPLE__)
    int present = 0;
    size_t plen = sizeof(present);
    if (sysctlbyname("hw.optional.arm.FEAT_CRC32", &present, &plen,
                     NULL, 0) != 0)
        return false;
    return present == 1;
#elif defined(__linux__)
    return (getauxval(AT_HWCAP) & (1UL << 7)) != 0; /* HWCAP_CRC32 */
#else
    return false;
#endif
}
#endif

#ifdef CRC32C_TARGET
static bool crc32c_selfcheck_stripes(const uint8_t *p)
{
    static const struct { size_t len, offset; } cases[] = {
        {768, 0}, {769, 3}, {1536, 0}, {2048, 0},
        {3072, 0}, {3073, 3}, {6144, 0}, {7001, 3},
    };
    const uint32_t seed = 0x12345678u;
    /* Both starting pointers share one software pass. Seed the unaligned
     * runs with the reference state at their start to compare each endpoint. */
    uint32_t unaligned_seed = crc32c_extend_sw(seed, p, 3);
    uint32_t expected = seed;
    size_t prev = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t end = cases[i].offset + cases[i].len;
        expected = crc32c_extend_sw(expected, p + prev, end - prev);
        uint32_t start = cases[i].offset == 0 ? seed : unaligned_seed;
        if (crc32c_hw_extend(start, p + cases[i].offset, cases[i].len) != expected)
            return false;
        prev = end;
    }
    return true;
}

static bool crc32c_selfcheck_small(const uint8_t *buf)
{
    uint32_t expected[8] = {
        UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
        0x12345678u, 0x12345678u, 0x12345678u, 0x12345678u,
    };
    for (size_t n = 0; n <= 64; n++) {
        size_t slot = n % 8;
        const uint8_t *p = buf + 2 * (slot % 4) + 1;
        uint32_t seed = slot < 4 ? UINT32_MAX : 0x12345678u;
        /* Each slot keeps the reference CRC at the previous length for its
         * alignment and seed. */
        size_t prev = n < 8 ? 0 : n - 8;
        expected[slot] = crc32c_extend_sw(expected[slot], p + prev, n - prev);
        if (crc32c_hw_extend(seed, p, n) != expected[slot])
            return false;
    }
    return crc32c_hw_extend(UINT32_MAX, NULL, 0) == UINT32_MAX;
}

static bool crc32c_hw_selfcheck(void)
{
    alignas(8) uint8_t buf[7001 + 7];
#if defined(__x86_64__) || defined(__aarch64__)
    memset(buf, 0, 2 * CRC32C_LONG_STRIPE);
    uint32_t short_crc = crc32c_extend_sw(~1u, buf, CRC32C_SHORT_STRIPE);
    uint32_t long_crc = crc32c_extend_sw(short_crc, buf, CRC32C_LONG_STRIPE - CRC32C_SHORT_STRIPE);
    uint32_t double_crc = crc32c_extend_sw(long_crc, buf, CRC32C_LONG_STRIPE);
    if (!crc32c_shift_check(g_crc32c_shift_short, ~short_crc) ||
        !crc32c_shift_check(g_crc32c_shift_long, ~long_crc) ||
        !crc32c_shift_check(g_crc32c_shift_double_long, ~double_crc))
        return false;
    crc32c_shift_table_init(g_crc32c_short, g_crc32c_shift_short);
    crc32c_shift_table_init(g_crc32c_long, g_crc32c_shift_long);
    crc32c_shift_table_init(g_crc32c_double_long, g_crc32c_shift_double_long);
#endif
    for (size_t i = 0; i < sizeof(buf); i++)
        buf[i] = (uint8_t)(i * 31u + i / 256u);
    return crc32c_selfcheck_small(buf) && crc32c_selfcheck_stripes(buf);
}
#endif

static void crc32c_init_once(void)
{
#if defined(__aarch64__)
    bool available = crc32c_arm_feat_crc32_present();
#elif defined(__x86_64__) || defined(__i386__)
    bool available = __builtin_cpu_supports("sse4.2");
#endif
#ifdef CRC32C_TARGET
    if (!available) return;
    g_crc32c_use_hw = crc32c_hw_selfcheck();
    if (!g_crc32c_use_hw) {
        fprintf(stderr,  // obs-ok:event-log-crc-selfcheck
                "[crc32c] hardware checksum check failed; "
                "using software checksums instead; no action needed\n");
    }
#endif
}

#endif /* !ZCL_CRC32C_PORTABLE_ONLY */

uint32_t zcl_crc32c_extend(uint32_t init_crc, const void *data, size_t len)
{
    if (len == 0)
        return init_crc;
#ifndef ZCL_CRC32C_PORTABLE_ONLY
#ifdef CRC32C_TARGET
    if (pthread_once(&g_crc32c_once, crc32c_init_once) == 0 && g_crc32c_use_hw)
        return crc32c_hw_extend(init_crc, data, len);
#endif
#endif
    return crc32c_extend_sw(init_crc, data, len);
}

uint32_t zcl_crc32c(const void *data, size_t len)
{
    return zcl_crc32c_extend(0u, data, len);
}

uint32_t zcl_crc32c_sw(const void *data, size_t len)
{
    return crc32c_extend_sw(0u, data, len);
}

bool zcl_crc32c_hw_available(void)
{
#ifndef ZCL_CRC32C_PORTABLE_ONLY
    return pthread_once(&g_crc32c_once, crc32c_init_once) == 0 && g_crc32c_use_hw;
#else
    return false;
#endif
}

const char *zcl_crc32c_impl_name(void)
{
#ifndef ZCL_CRC32C_PORTABLE_ONLY
    if (zcl_crc32c_hw_available()) {
#if defined(__aarch64__)
        return "hardware-armv8-crc32";
#else
        return "hardware-sse4.2";
#endif
    }
#endif
    return "software-table";
}

uint32_t zcl_crc32c_mask(uint32_t crc)
{
    return ((crc >> 15) | (crc << 17)) + 0xa282ead8u;
}

uint32_t zcl_crc32c_unmask(uint32_t masked)
{
    uint32_t rot = masked - 0xa282ead8u;
    return (rot >> 17) | (rot << 15);
}

/* Columns of a linear operator over GF(2), reflected bit order. */
static uint32_t crc32c_matrix_times(const uint32_t matrix[32], uint32_t vector)
{
    uint32_t sum = 0;
    for (unsigned i = 0; i < 32; i++) {
        sum ^= matrix[i] & (0u - (vector & 1u));
        vector >>= 1;
    }
    return sum;
}

static void crc32c_matrix_square(uint32_t square[32], const uint32_t matrix[32])
{
    for (unsigned i = 0; i < 32; i++)
        square[i] = crc32c_matrix_times(matrix, matrix[i]);
}

uint32_t zcl_crc32c_combine(uint32_t crc1, uint32_t crc2, uint64_t len2)
{
    if (len2 == 0) return crc1;
    uint32_t odd[32], even[32];
    odd[0] = CRC32C_POLYNOMIAL; /* one zero bit */
    for (unsigned i = 1; i < 32; i++) odd[i] = 1u << (i - 1);
    crc32c_matrix_square(even, odd); /* two zero bits */
    crc32c_matrix_square(odd, even); /* four zero bits */
    do {
        crc32c_matrix_square(even, odd); /* first power is one byte */
        if (len2 & 1u) crc1 = crc32c_matrix_times(even, crc1);
        len2 >>= 1;
        if (len2 == 0) break;
        crc32c_matrix_square(odd, even);
        if (len2 & 1u) crc1 = crc32c_matrix_times(odd, crc1);
        len2 >>= 1;
    } while (len2 != 0);
    return crc1 ^ crc2;
}

void zcl_crc32c_init(zcl_crc32c_ctx_t *ctx)
{
    if (ctx) ctx->crc = 0;
}

void zcl_crc32c_update(zcl_crc32c_ctx_t *ctx, const void *data, size_t len)
{
    if (ctx) ctx->crc = zcl_crc32c_extend(ctx->crc, data, len);
}

uint32_t zcl_crc32c_final(const zcl_crc32c_ctx_t *ctx)
{
    return ctx ? ctx->crc : 0u;
}
