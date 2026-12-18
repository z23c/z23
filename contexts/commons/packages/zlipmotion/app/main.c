/* Copyright 2026 Rhett Creighton. */
#include "zlipmotion/zlipmotion.h"

#include <math.h>
#include <stdio.h>

static bool show_timeline(void)
{
    const zlm_cue phrase[] = {
        {ZLM_PP, .000, .080, .2},
        {ZLM_AA, .080, .160, 1},
        {ZLM_PP, .235, .040, .4},
        {ZLM_OU, .335, .150, .8},
        {ZLM_SIL, .485, .055, 0},
    };
    const double times[] = {.040, .160, .255, .295, .410, 1.04};
    const zlm_config config = zlm_config_default();
    puts("seconds    jaw   close  pucker");
    for (size_t i = 0; i < sizeof times / sizeof times[0]; ++i) {
        zlm_pose pose;
        if (zlm_sample(&config, phrase, sizeof phrase / sizeof phrase[0],
                       times[i], 0, &pose) != ZCONTRACT_OK)
            return false;
        printf("%7.3f  %5.3f   %5.3f   %5.3f\n", times[i], pose.mouth.jaw_open,
               pose.mouth.lip_close, pose.mouth.lip_pucker);
    }
    return true;
}

static bool show_pcm(void)
{
    enum { rate = 16000, samples = 320 };
    float pcm[samples];
    for (size_t i = 0; i < samples; ++i)
        pcm[i] = (float)(.4 * sin(6.283185307179586 * 200 * i / rate));
    zlm_live live = {0};
    zlm_pcm_features frame;
    zlm_pose pose;
    if (zlm_analyze_pcm(pcm, samples, rate, &frame) != ZCONTRACT_OK ||
        zlm_step_pcm(&live, pcm, samples, rate, (double)samples / rate, &pose) != ZCONTRACT_OK)
        return false;
    printf("live tone rms %.3f, jaw %.3f, vowel %.3f\n", frame.rms,
           pose.mouth.jaw_open, pose.weights[ZLM_AA]);
    return true;
}

int main(void)
{
    if (show_timeline() && show_pcm())
        return 0;
    fputs("Speech motion example failed.\n", stderr);
    return 1;
}
