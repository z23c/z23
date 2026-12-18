/* SPDX-License-Identifier: Apache-2.0 */
static const uint8_t k_wav8[] = {
    'R', 'I', 'F', 'F', 0x34, 0, 0, 0, 'W', 'A', 'V', 'E',
    'J', 'U', 'N', 'K', 3, 0, 0, 0, 0x11, 0x22, 0x33, 0,
    'f', 'm', 't', ' ', 16, 0, 0, 0, 1, 0, 1, 0,
    0x40, 0x1f, 0, 0, 0x40, 0x1f, 0, 0, 1, 0, 8, 0,
    'd', 'a', 't', 'a', 4, 0, 0, 0, 0, 128, 255, 64
};

static const uint8_t k_wav8_odd[] = {
    'R', 'I', 'F', 'F', 0x28, 0, 0, 0, 'W', 'A', 'V', 'E',
    'f', 'm', 't', ' ', 16, 0, 0, 0, 1, 0, 1, 0,
    0x40, 0x1f, 0, 0, 0x40, 0x1f, 0, 0, 1, 0, 8, 0,
    'd', 'a', 't', 'a', 3, 0, 0, 0, 128, 0, 255, 0
};

static const uint8_t k_wav16[] = {
    'R', 'I', 'F', 'F', 0x2c, 0, 0, 0, 'W', 'A', 'V', 'E',
    'f', 'm', 't', ' ', 16, 0, 0, 0, 1, 0, 2, 0,
    0x44, 0xac, 0, 0, 0x10, 0xb1, 2, 0, 4, 0, 16, 0,
    'd', 'a', 't', 'a', 8, 0, 0, 0,
    0, 0, 0xff, 0x7f, 0, 0x80, 0xff, 0xff
};

static void wav_init(int16_t *samples, size_t capacity, struct zassetio_wav *wav)
{
    *wav = (struct zassetio_wav){
        .samples = samples, .sample_capacity = capacity,
        .sample_count = 99u, .sample_rate = 99u,
        .channels = 99u, .bits_per_sample = 99u
    };
}

static void test_wav8(void)
{
    static const int16_t expected[] = { -32768, 0, 32512, -16384 };
    int16_t samples[8];
    struct zassetio_wav wav;
    wav_init(samples, 8u, &wav);
    expect_true(zassetio_parse_wav(k_wav8, sizeof k_wav8, &wav),
                "WAV PCM8 and odd JUNK chunk parse");
    expect_true(wav.sample_count == 4u && wav.sample_rate == 8000u
                && wav.channels == 1u && wav.bits_per_sample == 8u,
                "WAV PCM8 metadata");
    expect_true(memcmp(samples, expected, sizeof expected) == 0,
                "WAV PCM8 normalization");
    wav_init(samples, 8u, &wav);
    expect_true(zassetio_parse_wav(k_wav8_odd, sizeof k_wav8_odd, &wav),
                "WAV odd data padding parse");
    expect_true(wav.sample_count == 3u && samples[0] == 0
                && samples[1] == -32768 && samples[2] == 32512,
                "WAV odd data samples");
}

static void test_wav16(void)
{
    static const int16_t expected[] = { 0, 32767, -32768, -1 };
    int16_t samples[8];
    struct zassetio_wav wav;
    wav_init(samples, 8u, &wav);
    expect_true(zassetio_parse_wav(k_wav16, sizeof k_wav16, &wav),
                "WAV PCM16 stereo parse");
    expect_true(wav.sample_count == 4u && wav.sample_rate == 44100u
                && wav.channels == 2u && wav.bits_per_sample == 16u,
                "WAV PCM16 metadata");
    expect_true(memcmp(samples, expected, sizeof expected) == 0,
                "WAV PCM16 little-endian samples");
}

static void test_wav_skipped_chunks(void)
{
    uint8_t changed[sizeof k_wav8];
    int16_t samples[8];
    struct zassetio_wav wav;
    memcpy(changed, k_wav8, sizeof changed);
    memcpy(changed + 12u, "LIST", 4u);
    wav_init(samples, 8u, &wav);
    expect_true(zassetio_parse_wav(changed, sizeof changed, &wav)
                && wav.sample_count == 4u,
                "WAV LIST chunk skip");
    memcpy(changed + 12u, "INFO", 4u);
    wav_init(samples, 8u, &wav);
    expect_true(zassetio_parse_wav(changed, sizeof changed, &wav)
                && wav.sample_count == 4u,
                "WAV INFO chunk skip");
}

static void test_wav_truncation(void)
{
    int16_t samples[8];
    struct zassetio_wav wav;
    size_t i;
    for (i = 0; i < sizeof k_wav8; i++) {
        wav_init(samples, 8u, &wav);
        expect_true(!zassetio_parse_wav(k_wav8, i, &wav),
                    "WAV truncation rejection");
        expect_true(wav.sample_count == 0u && wav.sample_rate == 0u
                    && wav.channels == 0u && wav.bits_per_sample == 0u,
                    "WAV truncation metadata reset");
    }
}

static void test_wav_mutations_safe(void)
{
    uint8_t changed[sizeof k_wav8];
    int16_t samples[8];
    struct zassetio_wav wav;
    size_t i;
    for (i = 0; i < sizeof changed; i++) {
        memcpy(changed, k_wav8, sizeof changed);
        changed[i] ^= 0x80u;
        wav_init(samples, 8u, &wav);
        if (zassetio_parse_wav(changed, sizeof changed, &wav))
            expect_true(wav.sample_count <= wav.sample_capacity,
                        "WAV mutation successful bound");
        else
            expect_true(wav.sample_count == 0u, "WAV mutation failure bound");
    }
}

static void wav_one_mutation(size_t offset, uint8_t value)
{
    uint8_t changed[sizeof k_wav8];
    int16_t samples[8];
    struct zassetio_wav wav;
    memcpy(changed, k_wav8, sizeof changed);
    changed[offset] = value;
    wav_init(samples, 8u, &wav);
    expect_true(!zassetio_parse_wav(changed, sizeof changed, &wav),
                "WAV targeted malformed rejection");
}

static void test_wav_bad_format(void)
{
    wav_one_mutation(0u, 'X');
    wav_one_mutation(8u, 'X');
    wav_one_mutation(4u, 0xffu);
    wav_one_mutation(16u, 0xffu);
    wav_one_mutation(24u, 'X');
    wav_one_mutation(28u, 15u);
    wav_one_mutation(32u, 3u);
    wav_one_mutation(34u, 0u);
    wav_one_mutation(34u, 3u);
    wav_one_mutation(36u, 0u);
    wav_one_mutation(40u, 1u);
    wav_one_mutation(44u, 2u);
    wav_one_mutation(46u, 24u);
    wav_one_mutation(48u, 'X');
}

static void test_wav_bad_extents(void)
{
    uint8_t changed[sizeof k_wav8 + 1u];
    uint8_t odd[sizeof k_wav8_odd];
    uint8_t wide[sizeof k_wav16];
    int16_t samples[8];
    struct zassetio_wav wav;
    memcpy(changed, k_wav8, sizeof k_wav8);
    changed[sizeof k_wav8] = 0;
    wav_init(samples, 8u, &wav);
    expect_true(!zassetio_parse_wav(changed, sizeof changed, &wav),
                "WAV trailing byte rejection");
    memcpy(odd, k_wav8_odd, sizeof odd);
    odd[4] = 0x27u;
    wav_init(samples, 8u, &wav);
    expect_true(!zassetio_parse_wav(odd, sizeof odd - 1u, &wav),
                "WAV missing odd padding rejection");
    memcpy(wide, k_wav16, sizeof wide);
    wide[4] = 0x2au;
    wide[40] = 6u;
    wav_init(samples, 8u, &wav);
    expect_true(!zassetio_parse_wav(wide, sizeof wide - 2u, &wav),
                "WAV incomplete PCM16 frame rejection");
}

static void test_wav_capacity_and_arguments(void)
{
    int16_t samples[8];
    struct zassetio_wav wav;
    wav_init(samples, 3u, &wav);
    samples[0] = 123;
    expect_true(!zassetio_parse_wav(k_wav8, sizeof k_wav8, &wav),
                "WAV sample capacity rejection");
    expect_true(wav.sample_count == 0u && samples[0] == 123,
                "WAV failure leaves PCM unwritten");
    wav_init(samples, 8u, &wav);
    expect_true(!zassetio_parse_wav(NULL, sizeof k_wav8, &wav),
                "WAV null bytes rejection");
    expect_true(!zassetio_parse_wav(k_wav8, sizeof k_wav8, NULL),
                "WAV null output rejection");
    wav.samples = NULL;
    expect_true(!zassetio_parse_wav(k_wav8, sizeof k_wav8, &wav),
                "WAV null sample storage rejection");
}
