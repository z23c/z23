/* purpose: Hardware-accelerated Montgomery Pasta Fp/Fq arithmetic for Ironwood Halo2 proving
 *          (x86-64 BMI2+ADX dual carry-chain, Apple Silicon / ARM64 mul/umulh CIOS, portable C23). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_field_accel.h"
#include "crypto/simd_dispatch.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif

__extension__ typedef unsigned __int128 iw_u128;

/* ---- Pasta prime constants (canonical & Montgomery) ---- */

static const uint64_t k_fp_mod[4] = {
    UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
    UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
};
static const uint64_t k_fp_inv_neg = UINT64_C(0x992d30ecffffffff);
static const uint64_t k_fp_r2[4] = {
    UINT64_C(0x8c78ecb30000000f), UINT64_C(0xd7d30dbd8b0de0e7),
    UINT64_C(0x7797a99bc3c95d18), UINT64_C(0x096d41af7b9cb714)
};

static const uint64_t k_fq_mod[4] = {
    UINT64_C(0x8c46eb2100000001), UINT64_C(0x224698fc0994a8dd),
    UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
};
static const uint64_t k_fq_inv_neg = UINT64_C(0x8c46eb20ffffffff);
static const uint64_t k_fq_r2[4] = {
    UINT64_C(0xfc9678ff0000000f), UINT64_C(0x67bb433d891a16e3),
    UINT64_C(0x7fae231004ccf590), UINT64_C(0x096d41af7ccfdaa9)
};
static const uint64_t k_one_raw[4] = { 1u, 0u, 0u, 0u };

/* ---- Portable CIOS 4-limb Montgomery multiply (always compiled) ---- */

static void iw_mont_mul_portable(uint64_t out[4], const uint64_t a[4], const uint64_t b[4],
                                 const uint64_t q[4], uint64_t inv)
{
    uint64_t t[5] = { 0, 0, 0, 0, 0 };
    for (size_t i = 0; i < 4; ++i) {
        iw_u128 c = 0;
        for (size_t j = 0; j < 4; ++j) {
            iw_u128 v = (iw_u128)a[j] * b[i] + t[j] + c;
            t[j] = (uint64_t)v;
            c = v >> 64;
        }
        t[4] = (uint64_t)c;

        uint64_t m = t[0] * inv;
        iw_u128 r0 = (iw_u128)m * q[0] + t[0];
        c = r0 >> 64;
        iw_u128 r1 = (iw_u128)m * q[1] + t[1] + c;
        t[0] = (uint64_t)r1;
        c = r1 >> 64;
        /* Both Pasta primes satisfy q[2] == 0. */
        iw_u128 r2 = (iw_u128)t[2] + c;
        t[1] = (uint64_t)r2;
        c = r2 >> 64;
        iw_u128 r3 = (iw_u128)m * q[3] + t[3] + c;
        t[2] = (uint64_t)r3;
        c = r3 >> 64;
        t[3] = t[4] + (uint64_t)c;
        t[4] = 0;
    }
    uint64_t d0, d1, d2, d3;
    iw_u128 d = (iw_u128)t[0] - q[0];
    d0 = (uint64_t)d; uint64_t br = (uint64_t)(d >> 127);
    d = (iw_u128)t[1] - q[1] - br;
    d1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (iw_u128)t[2] - br;
    d2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (iw_u128)t[3] - q[3] - br;
    d3 = (uint64_t)d; br = (uint64_t)(d >> 127);

    if (br) {
        out[0] = t[0]; out[1] = t[1]; out[2] = t[2]; out[3] = t[3];
    } else {
        out[0] = d0; out[1] = d1; out[2] = d2; out[3] = d3;
    }
}

static void iw_fp_mul_port(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_portable(out, a, b, k_fp_mod, k_fp_inv_neg);
}

static void iw_fq_mul_port(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_portable(out, a, b, k_fq_mod, k_fq_inv_neg);
}

/* ---- Tier 1 (x86-64): Real dual-carry-chain BMI2+ADX (MULX+ADCX+ADOX) ---- */

#if defined(__x86_64__) || defined(_M_X64)

#define IW_ADX_ROW(SRC, OFF, TLO, THI) \
    "mulxq " OFF "(" SRC "), %[lo], %[hi]\n\t" \
    "adcxq %[lo], %[" TLO "]\n\t" \
    "adoxq %[hi], %[" THI "]\n\t"

#define IW_ADX_ROUND4(BOFF, T0, T1, T2, T3, T4) \
    "xorl %k[lo], %k[lo]\n\t" \
    "movq " BOFF "(%[bp]), %%rdx\n\t" \
    IW_ADX_ROW("%[ap]",  "0", T0, T1) \
    IW_ADX_ROW("%[ap]",  "8", T1, T2) \
    IW_ADX_ROW("%[ap]", "16", T2, T3) \
    IW_ADX_ROW("%[ap]", "24", T3, T4) \
    "adcxq %[zmem], %[" T4 "]\n\t" \
    "adoxq %[zmem], %[" T4 "]\n\t" \
    "movq %[" T0 "], %%rdx\n\t" \
    "imulq %[inv], %%rdx\n\t" \
    "xorl %k[lo], %k[lo]\n\t" \
    IW_ADX_ROW("%[qp]",  "0", T0, T1) \
    IW_ADX_ROW("%[qp]",  "8", T1, T2) \
    IW_ADX_ROW("%[qp]", "16", T2, T3) \
    IW_ADX_ROW("%[qp]", "24", T3, T4) \
    "adcxq %[zmem], %[" T4 "]\n\t" \
    "adoxq %[zmem], %[" T4 "]\n\t"

__attribute__((target("bmi2,adx")))
static void iw_mont_mul_adx4(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                             const uint64_t q[4], uint64_t inv)
{
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    uint64_t lo, hi;
    uint64_t zmem = 0;

    __asm__(
        IW_ADX_ROUND4( "0", "t0", "t1", "t2", "t3", "t4")
        IW_ADX_ROUND4( "8", "t1", "t2", "t3", "t4", "t0")
        IW_ADX_ROUND4("16", "t2", "t3", "t4", "t0", "t1")
        IW_ADX_ROUND4("24", "t3", "t4", "t0", "t1", "t2")
        : [t0] "+&r"(t0), [t1] "+&r"(t1), [t2] "+&r"(t2), [t3] "+&r"(t3),
          [t4] "+&r"(t4), [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [ap] "r"(a), [bp] "r"(b), [qp] "r"(q), [inv] "m"(inv), [zmem] "m"(zmem)
        : "rdx", "cc", "memory");

    /* Live canonical/semi-reduced limbs sit in (t4, t0, t1, t2) < 2*q. */
    uint64_t d0 = t4, d1 = t0, d2 = t1, d3 = t2;
    __asm__(
        "subq  0(%[qp]), %[d0]\n\t"
        "sbbq  8(%[qp]), %[d1]\n\t"
        "sbbq 16(%[qp]), %[d2]\n\t"
        "sbbq 24(%[qp]), %[d3]\n\t"
        "cmovcq %[s0], %[d0]\n\t"
        "cmovcq %[s1], %[d1]\n\t"
        "cmovcq %[s2], %[d2]\n\t"
        "cmovcq %[s3], %[d3]\n\t"
        : [d0] "+&r"(d0), [d1] "+&r"(d1), [d2] "+&r"(d2), [d3] "+&r"(d3)
        : [s0] "r"(t4), [s1] "r"(t0), [s2] "r"(t1), [s3] "r"(t2), [qp] "r"(q)
        : "cc", "memory");

    r[0] = d0; r[1] = d1; r[2] = d2; r[3] = d3;
}

__attribute__((target("bmi2,adx")))
static void iw_fp_mul_adx(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_adx4(out, a, b, k_fp_mod, k_fp_inv_neg);
}

__attribute__((target("bmi2,adx")))
static void iw_fq_mul_adx(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_adx4(out, a, b, k_fq_mod, k_fq_inv_neg);
}

#endif /* x86_64 */

/* ---- Tier 1 (Apple Silicon / ARM64): Register-resident mul/umulh CIOS ---- */

#if defined(__aarch64__)

/* Exploits Pasta prime structure: q[2] == 0 and q[3] == 2^62 (m*q[3] = lsl #62 / lsr #2). */
#define IW_ARM64_ROUND(BI, T0, T1, T2, T3, T4) \
    "mul   %[l0], %[a0], %[" BI "]\n\t" \
    "mul   %[l1], %[a1], %[" BI "]\n\t" \
    "mul   %[l2], %[a2], %[" BI "]\n\t" \
    "mul   %[l3], %[a3], %[" BI "]\n\t" \
    "adds  %[" T0 "], %[" T0 "], %[l0]\n\t" \
    "adcs  %[" T1 "], %[" T1 "], %[l1]\n\t" \
    "adcs  %[" T2 "], %[" T2 "], %[l2]\n\t" \
    "adcs  %[" T3 "], %[" T3 "], %[l3]\n\t" \
    "adc   %[" T4 "], %[" T4 "], xzr\n\t" \
    "umulh %[l0], %[a0], %[" BI "]\n\t" \
    "umulh %[l1], %[a1], %[" BI "]\n\t" \
    "umulh %[l2], %[a2], %[" BI "]\n\t" \
    "umulh %[l3], %[a3], %[" BI "]\n\t" \
    "adds  %[" T1 "], %[" T1 "], %[l0]\n\t" \
    "adcs  %[" T2 "], %[" T2 "], %[l1]\n\t" \
    "adcs  %[" T3 "], %[" T3 "], %[l2]\n\t" \
    "adc   %[" T4 "], %[" T4 "], %[l3]\n\t" \
    "mul   %[m],  %[" T0 "], %[inv]\n\t" \
    "mul   %[l0], %[q0], %[m]\n\t" \
    "mul   %[l1], %[q1], %[m]\n\t" \
    "lsl   %[l3], %[m],  #62\n\t" \
    "adds  xzr,   %[" T0 "], %[l0]\n\t" \
    "adcs  %[" T1 "], %[" T1 "], %[l1]\n\t" \
    "adcs  %[" T2 "], %[" T2 "], xzr\n\t" \
    "adcs  %[" T3 "], %[" T3 "], %[l3]\n\t" \
    "adc   %[" T4 "], %[" T4 "], xzr\n\t" \
    "umulh %[l0], %[q0], %[m]\n\t" \
    "umulh %[l1], %[q1], %[m]\n\t" \
    "lsr   %[l3], %[m],  #2\n\t" \
    "adds  %[" T1 "], %[" T1 "], %[l0]\n\t" \
    "adcs  %[" T2 "], %[" T2 "], %[l1]\n\t" \
    "adcs  %[" T3 "], %[" T3 "], xzr\n\t" \
    "adc   %[" T4 "], %[" T4 "], %[l3]\n\t" \
    "mov   %[" T0 "], #0\n\t"

static void iw_mont_mul_arm64(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                              const uint64_t q[4], uint64_t inv)
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    uint64_t q0 = q[0], q1 = q[1];
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    uint64_t l0, l1, l2, l3, m;

    __asm__(
        IW_ARM64_ROUND("b0", "t0", "t1", "t2", "t3", "t4")
        IW_ARM64_ROUND("b1", "t1", "t2", "t3", "t4", "t0")
        IW_ARM64_ROUND("b2", "t2", "t3", "t4", "t0", "t1")
        IW_ARM64_ROUND("b3", "t3", "t4", "t0", "t1", "t2")
        "mov   %[m],  #0x4000000000000000\n\t"
        "subs  %[l0], %[t4], %[q0]\n\t"
        "sbcs  %[l1], %[t0], %[q1]\n\t"
        "sbcs  %[l2], %[t1], xzr\n\t"
        "sbcs  %[l3], %[t2], %[m]\n\t"
        "csel  %[t4], %[l0], %[t4], cs\n\t"
        "csel  %[t0], %[l1], %[t0], cs\n\t"
        "csel  %[t1], %[l2], %[t1], cs\n\t"
        "csel  %[t2], %[l3], %[t2], cs\n\t"
        : [t0] "+&r"(t0), [t1] "+&r"(t1), [t2] "+&r"(t2), [t3] "+&r"(t3),
          [t4] "+&r"(t4), [l0] "=&r"(l0), [l1] "=&r"(l1), [l2] "=&r"(l2),
          [l3] "=&r"(l3), [m] "=&r"(m)
        : [a0] "r"(a0), [a1] "r"(a1), [a2] "r"(a2), [a3] "r"(a3),
          [b0] "r"(b0), [b1] "r"(b1), [b2] "r"(b2), [b3] "r"(b3),
          [q0] "r"(q0), [q1] "r"(q1), [inv] "r"(inv)
        : "cc");

    r[0] = t4; r[1] = t0; r[2] = t1; r[3] = t2;
}

static void iw_fp_mul_arm64(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_arm64(out, a, b, k_fp_mod, k_fp_inv_neg);
}

static void iw_fq_mul_arm64(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    iw_mont_mul_arm64(out, a, b, k_fq_mod, k_fq_inv_neg);
}

#endif /* __aarch64__ */

/* ---- Runtime dispatch & startup KAT self-tests ---- */

typedef void (*iw_mul4_fn)(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]);

static _Atomic(iw_mul4_fn) g_fp_mul = iw_fp_mul_port;
static _Atomic(iw_mul4_fn) g_fq_mul = iw_fq_mul_port;
static char g_tier_name[64] = "portable (__int128)";
static pthread_once_t g_accel_once = PTHREAD_ONCE_INIT;

static bool kat_mul_pair(iw_mul4_fn fp_fn, iw_mul4_fn fq_fn)
{
    static const uint64_t a[4] = {
        UINT64_C(0x8a1b2c3d4e5f6789), UINT64_C(0x1122334455667788),
        UINT64_C(0x9988776655443322), UINT64_C(0x3fedcba987654321)
    };
    static const uint64_t b[4] = {
        UINT64_C(0x76543210fedcba98), UINT64_C(0x123456789abcdef0),
        UINT64_C(0x0fedcba987654321), UINT64_C(0x2abcdef012345678)
    };
    uint64_t r1[4], r2[4];
    fp_fn(r1, a, b); iw_fp_mul_port(r2, a, b);
    if (memcmp(r1, r2, sizeof r1) != 0) return false;
    fq_fn(r1, a, b); iw_fq_mul_port(r2, a, b);
    if (memcmp(r1, r2, sizeof r1) != 0) return false;
    uint64_t pm1[4] = { k_fp_mod[0] - 1u, k_fp_mod[1], k_fp_mod[2], k_fp_mod[3] };
    uint64_t qm1[4] = { k_fq_mod[0] - 1u, k_fq_mod[1], k_fq_mod[2], k_fq_mod[3] };
    fp_fn(r1, pm1, pm1); iw_fp_mul_port(r2, pm1, pm1);
    if (memcmp(r1, r2, sizeof r1) != 0) return false;
    fq_fn(r1, qm1, qm1); iw_fq_mul_port(r2, qm1, qm1);
    return memcmp(r1, r2, sizeof r1) == 0;
}

static void iw_accel_init_once(void)
{
    iw_mul4_fn fp_fn = iw_fp_mul_port;
    iw_mul4_fn fq_fn = iw_fq_mul_port;
    const char *base_name = "portable (__int128)";

#if defined(__x86_64__) || defined(_M_X64)
    struct simd_cpu_words w;
    simd_cpu_words_probe(&w);
    bool has_adx = w.leaf7_valid && ((w.leaf7_ebx >> 8) & 1u) && ((w.leaf7_ebx >> 19) & 1u);
    if (has_adx && kat_mul_pair(iw_fp_mul_adx, iw_fq_mul_adx)) {
        fp_fn = iw_fp_mul_adx;
        fq_fn = iw_fq_mul_adx;
        base_name = "x86-64 BMI2+ADX";
    }
#elif defined(__aarch64__)
    if (kat_mul_pair(iw_fp_mul_arm64, iw_fq_mul_arm64)) {
        fp_fn = iw_fp_mul_arm64;
        fq_fn = iw_fq_mul_arm64;
        base_name = "ARM64 (mul/umulh)";
    }
#endif

    atomic_store_explicit(&g_fp_mul, fp_fn, memory_order_relaxed);
    atomic_store_explicit(&g_fq_mul, fq_fn, memory_order_relaxed);

    iw_rpn_init();
    const char *rpn_tier = iw_rpn_tier_name();
    if (rpn_tier && rpn_tier[0] != '\0')
        snprintf(g_tier_name, sizeof g_tier_name, "%s + %s", base_name, rpn_tier);
    else
        snprintf(g_tier_name, sizeof g_tier_name, "%s", base_name);
}

void iw_accel_init(void)
{
    pthread_once(&g_accel_once, iw_accel_init_once);
}

const char *iw_accel_tier_name(void)
{
    iw_accel_init();
    return g_tier_name;
}

struct zcl_result iw_accel_self_test(void)
{
    iw_accel_init();
    iw_mul4_fn fp_fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    iw_mul4_fn fq_fn = atomic_load_explicit(&g_fq_mul, memory_order_relaxed);
    if (!kat_mul_pair(fp_fn, fq_fn))
        return ZCL_ERR(-1, "Active Montgomery field multiplier failed KAT");
    return iw_rpn_self_test();
}

/* ---- Public Montgomery wrappers ---- */

void iw_fp_m_mul(struct pallas_fp *out, const struct pallas_fp *a, const struct pallas_fp *b)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    fn(out->limb, a->limb, b->limb);
}

void iw_fp_to_mont(struct pallas_fp *out, const struct pallas_fp *a)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    fn(out->limb, a->limb, k_fp_r2);
}

void iw_fp_from_mont(struct pallas_fp *out, const struct pallas_fp *a)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    fn(out->limb, a->limb, k_one_raw);
}

void iw_fp_arr_to_mont(struct pallas_fp *dst, const struct pallas_fp *src, size_t n)
{
    iw_accel_init();
    iw_mul4_fn fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    for (size_t i = 0; i < n; ++i) fn(dst[i].limb, src[i].limb, k_fp_r2);
}

void iw_fp_arr_from_mont(struct pallas_fp *dst, const struct pallas_fp *src, size_t n)
{
    iw_accel_init();
    iw_mul4_fn fn = atomic_load_explicit(&g_fp_mul, memory_order_relaxed);
    for (size_t i = 0; i < n; ++i) fn(dst[i].limb, src[i].limb, k_one_raw);
}

void iw_fq_m_mul(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fq_mul, memory_order_relaxed);
    fn(out->limb, a->limb, b->limb);
}

void iw_fq_to_mont(struct pallas_fq *out, const struct pallas_fq *a)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fq_mul, memory_order_relaxed);
    fn(out->limb, a->limb, k_fq_r2);
}

void iw_fq_from_mont(struct pallas_fq *out, const struct pallas_fq *a)
{
    iw_mul4_fn fn = atomic_load_explicit(&g_fq_mul, memory_order_relaxed);
    fn(out->limb, a->limb, k_one_raw);
}

struct zcl_result iw_fq_m_invert(struct pallas_fq *out, const struct pallas_fq *a)
{
    if (!out || !a) return ZCL_ERR(-1, "iw_fq_m_invert: null argument");
    if (iw_fq_is_zero_fast(a)) return ZCL_ERR(-1, "Cannot invert zero in Fq");
    /* Fermat: a^{q - 2} mod q in Montgomery form. */
    static const uint64_t qm2[4] = {
        UINT64_C(0x8c46eb20ffffffff), UINT64_C(0x224698fc0994a8dd),
        UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
    };
    struct pallas_fq res = {{
        UINT64_C(0x5b2b3e9cfffffffd), UINT64_C(0x992c350be3420567),
        UINT64_C(0xffffffffffffffff), UINT64_C(0x3fffffffffffffff)
    }}; /* 1 in Mont(Fq) = R mod q */
    struct pallas_fq base = *a;
    iw_mul4_fn fn = atomic_load_explicit(&g_fq_mul, memory_order_relaxed);
    for (int w = 0; w < 4; ++w) {
        uint64_t bits = qm2[w];
        for (int b = 0; b < 64; ++b) {
            if ((bits >> b) & 1u) fn(res.limb, res.limb, base.limb);
            fn(base.limb, base.limb, base.limb);
        }
    }
    *out = res;
    return ZCL_OK;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
