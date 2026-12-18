/* Copyright 2026 Rhett Creighton. */
#ifndef ZLIPMOTION_H
#define ZLIPMOTION_H

#include "zcontract/zcontract.h"
#include "zfacial/zfacial.h"

typedef enum {
    ZLM_SIL, ZLM_PP, ZLM_FF, ZLM_TH, ZLM_DD, ZLM_KK, ZLM_CH, ZLM_SS,
    ZLM_NN, ZLM_RR, ZLM_AA, ZLM_E, ZLM_IH, ZLM_OH, ZLM_OU,
    ZLM_VISEME_COUNT
} zlm_viseme;

typedef struct {
    zlm_viseme viseme_id;
    double start_s, duration_s, stress;
} zlm_cue;

typedef struct {
    double pre_ramp_s, post_ramp_s;
} zlm_config;

typedef struct {
    double jaw_open, lip_funnel, lip_pucker, lip_stretch, tongue_tip, lip_close;
} zlm_articulators;

typedef struct {
    double weights[ZLM_VISEME_COUNT];
    zlm_articulators mouth;
    zfac_pose facial;
} zlm_pose;

typedef struct {
    double rms, ac_rms, zero_crossing_rate;
} zlm_pcm_features;

typedef struct {
    double voiced, fricative;
} zlm_activity;

/* Zero-initialize before the first live frame. Subsequent calls own the update. */
typedef struct {
    zlm_activity first, second;
} zlm_live;

zlm_config zlm_config_default(void);

/* ASCII viseme labels or phoneme tokens, case insensitive, with optional
 * trailing vowel stress digit 0, 1 or 2. The token spans exactly length bytes. */
enum zcontract_err zlm_viseme_for_token(const char *token, size_t length, zlm_viseme *out);

/* Sample absolute speech time, with optional normalized audio energy (use zero
 * for cue-only sampling). Starts are nondecreasing and may overlap. Zero-length
 * cues are inert. Pass a non-null cue pointer even for an empty timeline. */
enum zcontract_err zlm_sample(const zlm_config *config, const zlm_cue *cues, size_t count,
                              double time_s, double audio_energy, zlm_pose *out);

/* Frames contain one or more normalized mono samples in [-1, 1].
 * Zero-crossing rate is a fraction of adjacent sample intervals. */
enum zcontract_err zlm_analyze_pcm(const float *pcm, size_t count, int sample_rate,
                                   zlm_pcm_features *out);

/* One observation held over dt_s seconds. Only successful calls update live
 * and out. Every API leaves its outputs untouched on error. */
enum zcontract_err zlm_step_pcm(zlm_live *live, const float *pcm, size_t count,
                                int sample_rate, double dt_s, zlm_pose *out);

#endif
