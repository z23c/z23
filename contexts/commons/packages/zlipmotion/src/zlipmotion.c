/* Copyright 2026 Rhett Creighton. */
#include "zlipmotion/zlipmotion.h"

#include <math.h>
#include <string.h>

typedef struct {
    zlm_articulators mouth;
    double alpha, theta;
} viseme_profile;

static const viseme_profile profiles[ZLM_VISEME_COUNT] = {
    /* Bilabial closure uses the taper alone, with full dominance in the core. */
    [ZLM_PP] = {{0, 0, 0, 0, 0, 1}, 1, 0},
    [ZLM_FF] = {{.20, 0, 0, .58, 0, 0}, .86, 2},
    [ZLM_TH] = {{.24, 0, 0, .22, .89, 0}, .83, 2},
    [ZLM_DD] = {{.25, 0, 0, .10, .82, 0}, .83, 2},
    [ZLM_KK] = {{.36, .08, 0, .07, .05, 0}, .81, 2},
    [ZLM_CH] = {{.28, .53, .36, .12, .33, 0}, .89, 2},
    [ZLM_SS] = {{.22, 0, 0, .92, .29, 0}, .92, 2},
    [ZLM_NN] = {{.25, 0, 0, .15, .73, 0}, .82, 2},
    [ZLM_RR] = {{.30, .38, .26, .05, .33, 0}, .88, 2},
    [ZLM_AA] = {{1, .06, 0, .14, 0, 0}, 1, 1.35},
    [ZLM_E]  = {{.58, 0, 0, .83, 0, 0}, .96, 1.35},
    [ZLM_IH] = {{.41, 0, 0, .59, 0, 0}, .94, 1.35},
    [ZLM_OH] = {{.68, .91, .69, 0, 0, 0}, 1, 1.2},
    [ZLM_OU] = {{.36, .95, 1, 0, 0, 0}, 1, 1.2},
};

static double unit(double x)
{
    return fmin(1, fmax(0, x));
}

static double smoothstep(double x)
{
    x = unit(x);
    return x * x * (3 - 2 * x);
}

static bool in_unit(double x)
{
    return x >= 0 && x <= 1;
}

zlm_config zlm_config_default(void)
{
    return (zlm_config){.090, .055};
}

typedef struct { char label[3]; zlm_viseme id; } phoneme;

static const phoneme phonemes[] = {
    {"AA", ZLM_AA}, {"AE", ZLM_AA}, {"AH", ZLM_AA}, {"AO", ZLM_OH},
    {"AW", ZLM_OH}, {"AX", ZLM_AA}, {"AY", ZLM_AA}, {"B", ZLM_PP},
    {"CH", ZLM_CH}, {"D", ZLM_DD}, {"DD", ZLM_DD}, {"DH", ZLM_TH},
    {"E", ZLM_E}, {"EH", ZLM_E}, {"ER", ZLM_RR}, {"EY", ZLM_E},
    {"F", ZLM_FF}, {"FF", ZLM_FF}, {"G", ZLM_KK}, {"HH", ZLM_AA},
    {"IH", ZLM_IH}, {"IX", ZLM_IH}, {"IY", ZLM_IH}, {"JH", ZLM_CH},
    {"K", ZLM_KK}, {"KK", ZLM_KK}, {"L", ZLM_NN}, {"M", ZLM_PP},
    {"N", ZLM_NN}, {"NG", ZLM_KK}, {"NN", ZLM_NN}, {"OH", ZLM_OH},
    {"OU", ZLM_OU}, {"OW", ZLM_OH}, {"OY", ZLM_OH}, {"P", ZLM_PP},
    {"PP", ZLM_PP}, {"R", ZLM_RR}, {"RR", ZLM_RR}, {"S", ZLM_SS},
    {"SH", ZLM_CH}, {"SS", ZLM_SS}, {"T", ZLM_DD}, {"TH", ZLM_TH},
    {"UH", ZLM_OU}, {"UW", ZLM_OU}, {"V", ZLM_FF}, {"W", ZLM_OU},
    {"Y", ZLM_IH}, {"Z", ZLM_SS}, {"ZH", ZLM_CH},
};

static char ascii_upper(unsigned char c)
{
    return c >= 0x61 && c <= 0x7a ? (char)(c - 0x20) : (char)c;
}

static bool vowel_token(const char *label)
{
    return strchr("AEIOU", label[0]) != NULL;
}

enum zcontract_err zlm_viseme_for_token(const char *token, size_t length, zlm_viseme *out)
{
    if (!token || !out || length == 0 || length > 3)
        return ZCONTRACT_INVALID_ARG;
    char label[4] = {0};
    for (size_t i = 0; i < length; ++i) {
        if (token[i] == '\0')
            return ZCONTRACT_INVALID_ARG;
        label[i] = ascii_upper((unsigned char)token[i]);
    }
    if (strcmp(label, "SIL") == 0) {
        *out = ZLM_SIL;
        return ZCONTRACT_OK;
    }
    const char tail = label[length - 1];
    if (length > 1 && tail >= '0' && tail <= '2' && vowel_token(label))
        label[length - 1] = '\0';
    for (size_t i = 0; i < sizeof phonemes / sizeof phonemes[0]; ++i) {
        if (strcmp(label, phonemes[i].label) == 0) {
            *out = phonemes[i].id;
            return ZCONTRACT_OK;
        }
    }
    return ZCONTRACT_NOT_FOUND;
}

static bool valid_config(const zlm_config *config)
{
    return config && isfinite(config->pre_ramp_s) && config->pre_ramp_s >= 0 &&
           isfinite(config->post_ramp_s) && config->post_ramp_s >= 0;
}

static bool valid_cue(const zlm_config *config, const zlm_cue *cue, double previous)
{
    if ((unsigned)cue->viseme_id >= ZLM_VISEME_COUNT ||
        !isfinite(cue->start_s) || cue->start_s < previous ||
        !isfinite(cue->duration_s) || cue->duration_s < 0 || !in_unit(cue->stress))
        return false;
    const double half = .5 * cue->duration_s;
    return isfinite(cue->start_s + cue->duration_s) &&
           isfinite(half + config->pre_ramp_s) && isfinite(half + config->post_ramp_s);
}

static double dominance(const zlm_config *config, const zlm_cue *cue, double time_s)
{
    if (cue->viseme_id == ZLM_SIL || cue->duration_s == 0)
        return 0;
    const double half = .5 * cue->duration_s;
    const double offset = time_s - (cue->start_s + half);
    const double ramp = offset < 0 ? config->pre_ramp_s : config->post_ramp_s;
    const double span = half + ramp;
    const double distance = fabs(offset);
    const viseme_profile *profile = &profiles[cue->viseme_id];
    if (distance == 0)
        return profile->alpha;
    if (distance >= span)
        return 0;
    const double relative = distance / span;
    const double taper = smoothstep((span - distance) / (ramp + .5 * half));
    return profile->alpha * exp(-profile->theta * relative * relative) * taper;
}

typedef struct {
    double raw[ZLM_VISEME_COUNT];
    double jaw[ZLM_VISEME_COUNT];
    double other_silence, unsealed;
} blend;

/* Accumulate probabilistic coverage separately from the relative dominance
 * proportions. The lip seal reserves its share before the other cues blend. */
static void collect(blend *mix, const zlm_cue *cue, double weight, double energy)
{
    zlm_viseme id = cue->viseme_id;
    if (id == ZLM_PP) {
        mix->unsealed *= 1 - weight;
    } else {
        mix->other_silence *= 1 - weight;
        mix->raw[id] += weight;
        mix->jaw[id] += weight * (.75 + .25 * fmax(cue->stress, energy));
    }
}

static void project(zlm_pose *pose, const double jaw[ZLM_VISEME_COUNT])
{
    zlm_articulators *mouth = &pose->mouth;
    for (size_t i = ZLM_PP; i < ZLM_VISEME_COUNT; ++i) {
        const double w = pose->weights[i];
        const zlm_articulators *shape = &profiles[i].mouth;
        mouth->jaw_open += shape->jaw_open * jaw[i];
        mouth->lip_funnel += shape->lip_funnel * w;
        mouth->lip_pucker += shape->lip_pucker * w;
        mouth->lip_stretch += shape->lip_stretch * w;
        mouth->tongue_tip += shape->tongue_tip * w;
    }
    mouth->lip_close = pose->weights[ZLM_PP];
    mouth->jaw_open = fmin(unit(mouth->jaw_open), 1 - mouth->lip_close);
    mouth->lip_funnel = unit(mouth->lip_funnel);
    mouth->lip_pucker = unit(mouth->lip_pucker);
    mouth->lip_stretch = unit(mouth->lip_stretch);
    mouth->tongue_tip = unit(mouth->tongue_tip);
    pose->facial.w[ZFAC_JAW_OPEN] = mouth->jaw_open;
    pose->facial.w[ZFAC_LIPS_PART] = mouth->jaw_open;
    pose->facial.w[ZFAC_FUNNEL] = mouth->lip_funnel;
    pose->facial.w[ZFAC_PUCKER] = mouth->lip_pucker;
    pose->facial.w[ZFAC_LIP_STRETCH] = mouth->lip_stretch;
    pose->facial.w[ZFAC_LIP_PRESS] = mouth->lip_close;
}

static zlm_pose blend_pose(const blend *mix)
{
    zlm_pose pose = {0};
    double jaw[ZLM_VISEME_COUNT] = {0};
    double raw_total = 0;
    for (size_t i = ZLM_FF; i < ZLM_VISEME_COUNT; ++i)
        raw_total += mix->raw[i];
    const double active = mix->unsealed * (1 - mix->other_silence);
    if (raw_total > 0) {
        for (size_t i = ZLM_FF; i < ZLM_VISEME_COUNT; ++i) {
            pose.weights[i] = (mix->raw[i] / raw_total) * active;
            jaw[i] = (mix->jaw[i] / raw_total) * active;
        }
    }
    pose.weights[ZLM_PP] = 1 - mix->unsealed;
    pose.weights[ZLM_SIL] = mix->unsealed * mix->other_silence;
    project(&pose, jaw);
    return pose;
}

enum zcontract_err zlm_sample(const zlm_config *config, const zlm_cue *cues, size_t count,
                              double time_s, double audio_energy, zlm_pose *out)
{
    if (!valid_config(config) || !cues || !out || !isfinite(time_s) ||
        !in_unit(audio_energy))
        return ZCONTRACT_INVALID_ARG;

    blend mix = {.other_silence = 1, .unsealed = 1};
    double previous = -INFINITY;
    for (size_t i = 0; i < count; ++i) {
        const zlm_cue *cue = &cues[i];
        if (!valid_cue(config, cue, previous))
            return ZCONTRACT_INVALID_ARG;
        previous = cue->start_s;
        const double weight = dominance(config, cue, time_s);
        if (weight > 0)
            collect(&mix, cue, weight, audio_energy);
    }
    *out = blend_pose(&mix);
    return ZCONTRACT_OK;
}

enum zcontract_err zlm_analyze_pcm(const float *pcm, size_t count, int sample_rate,
                                   zlm_pcm_features *out)
{
    if (!pcm || !out || count == 0 || sample_rate <= 0)
        return ZCONTRACT_INVALID_ARG;

    double square = 0, mean = 0, variance = 0;
    size_t crossings = 0;
    int last_sign = 0;
    for (size_t i = 0; i < count; ++i) {
        const double x = pcm[i];
        if (!(fabs(x) <= 1))
            return ZCONTRACT_INVALID_ARG;
        const double delta = x - mean;
        mean += delta / (double)(i + 1);
        variance += delta * (x - mean);
        square += x * x;
        const int sign = (x > 0) - (x < 0);
        if (sign != 0) {
            crossings += last_sign != 0 && sign != last_sign;
            last_sign = sign;
        }
    }
    *out = (zlm_pcm_features){
        .rms = sqrt(unit(square / (double)count)),
        .ac_rms = sqrt(unit(variance / (double)count)),
        .zero_crossing_rate = count > 1 ? (double)crossings / (double)(count - 1) : 0,
    };
    return ZCONTRACT_OK;
}

static zlm_activity pcm_target(zlm_pcm_features features, int sample_rate)
{
    const double crossing_hz = .5 * sample_rate * features.zero_crossing_rate;
    const double fricative = smoothstep((crossing_hz - 650) / 2550);
    const double activity = smoothstep((features.ac_rms - .003) / .22);
    return (zlm_activity){activity * (1 - fricative), activity * fricative};
}

static bool valid_activity(zlm_activity activity)
{
    return in_unit(activity.voiced) && in_unit(activity.fricative) &&
           activity.voiced + activity.fricative <= 1 + 1e-12;
}

static zlm_activity bounded_activity(zlm_activity activity)
{
    activity.voiced = unit(activity.voiced);
    activity.fricative = fmin(unit(activity.fricative), 1 - activity.voiced);
    return activity;
}

static void smooth_activity(zlm_live *live, zlm_activity target, double dt)
{
    const double x = 60 * fmin(dt, 1);
    const double decay = exp(-x);
    const double carry = x * decay;
    const double rise = -expm1(-x);
    const double attack = fmax(0, rise - carry);
    live->second = bounded_activity((zlm_activity){
        decay * live->second.voiced + carry * live->first.voiced + attack * target.voiced,
        decay * live->second.fricative + carry * live->first.fricative +
            attack * target.fricative,
    });
    live->first = bounded_activity((zlm_activity){
        decay * live->first.voiced + rise * target.voiced,
        decay * live->first.fricative + rise * target.fricative,
    });
    const double residual = live->first.voiced + live->first.fricative +
                            live->second.voiced + live->second.fricative;
    if (target.voiced == 0 && target.fricative == 0 && residual < 1e-10)
        *live = (zlm_live){0};
}

static zlm_pose pcm_pose(zlm_activity activity)
{
    zlm_pose pose = {0};
    double jaw[ZLM_VISEME_COUNT] = {0};
    const double voiced = activity.voiced, fricative = activity.fricative;
    pose.weights[ZLM_AA] = voiced;
    pose.weights[ZLM_SS] = fricative;
    pose.weights[ZLM_SIL] = unit(1 - voiced - fricative);
    jaw[ZLM_AA] = voiced;
    jaw[ZLM_SS] = .35 * fricative;
    project(&pose, jaw);
    return pose;
}

enum zcontract_err zlm_step_pcm(zlm_live *live, const float *pcm, size_t count,
                                int sample_rate, double dt_s, zlm_pose *out)
{
    if (!live || !out || !zcontract_si_finite_dt(dt_s) ||
        !valid_activity(live->first) || !valid_activity(live->second))
        return ZCONTRACT_INVALID_ARG;
    zlm_pcm_features features;
    enum zcontract_err error = zlm_analyze_pcm(pcm, count, sample_rate, &features);
    if (error != ZCONTRACT_OK)
        return error;

    zlm_live next = *live;
    smooth_activity(&next, pcm_target(features, sample_rate), dt_s);
    *out = pcm_pose(next.second);
    *live = next;
    return ZCONTRACT_OK;
}
