/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "../../../apps/skycombat/src/openworld_tv.c"
#include "../../../apps/skycombat/src/gpu_runtime.c"

static int walk(void)
{
    int failures=0;
    struct ow_world w;
    ow_world_init(&w);
    struct ow_input ahead={.forward=1};
    ASSERT(!w.in_house);
    for(int i=0;i<180;i++) ow_world_step(&w,ahead,1.f/60);
    ASSERT(w.in_house && fabsf(w.z-5)<.01f);
    ASSERT(fabsf(w.pose.arm[0])>.1f && w.pose.arm[0]==-w.pose.arm[1]);
    ASSERT(w.pose.knee[0]+w.pose.knee[1]>.02f);
    ow_world_set_puppet_override(&w,OW_RIGHT_ARM|OW_LEFT_LEG|OW_FACE,
        (struct ow_man_pose){.arm={0,2},.knee={1,0},.smile=1});
    ow_world_step(&w,(struct ow_input){.right=1},.1f);
    ASSERT(w.pose.arm[1]==2 && w.pose.knee[0]==1 && w.pose.smile==1);
    for(int i=0;i<24;i++) ow_world_step(&w,(struct ow_input){.right=1},.1f);
    ASSERT(w.x>5.44f && w.x<5.47f && w.eye_z<5.8f && w.arm_length<1);
    for(int i=0;i<50;i++) ow_world_step(&w,ahead,.1f);
    ASSERT(w.z< -5.44f && w.z> -5.47f);
    ow_world_init(&w);
    w.x=2;
    for(int i=0;i<35;i++) ow_world_step(&w,ahead,.1f);
    ASSERT(!w.in_house && w.z>=6.33f && w.z<6.35f);
_test_next:
    return failures;
}

static int viewing(void)
{
    int failures=0;
    struct ow_world w;
    ow_world_init(&w);
    w.z=-2.75f;
    ow_world_step(&w,(struct ow_input){0},0);
    ASSERT(w.tv_cosine>.995f);
    float gain=w.tv_gain;
    for(int i=0;i<10;i++) ow_world_step(&w,(struct ow_input){.right=1},.1f);
    ASSERT(fabsf(w.tv_cosine-.7071f)<.003f && w.tv_gain<gain);
    ASSERT(w.pose.head_yaw<-.5f);
    w.x=-2; w.z=.45f; w.tilt=-.3f;
    ow_world_step(&w,(struct ow_input){0},.1f);
    ASSERT(w.eye_z<.9f && w.arm_length<.5f);
_test_next:
    return failures;
}

static int movement(void)
{
    int failures=0;
    struct ow_world w;
    ow_world_init(&w);
    ow_world_step(&w,(struct ow_input){.orbit=1.5707963f,.forward=1,.sprint=true},.1f);
    ASSERT(fabsf(w.x-.6f)<.001f && fabsf(w.z-14)<.001f);
    ow_world_step(&w,(struct ow_input){.jump=true,.wave=true},.1f);
    ASSERT(w.y>.4f && w.pose.arm[1]>2 && w.pose.smile==1);
    for(int i=0;i<16;i++) ow_world_step(&w,(struct ow_input){.crouch=true},.1f);
    ASSERT(w.y==0 && w.target_y<1.1f && w.pose.knee[0]>1.9f);
    ow_world_init(&w);
    w.x=4;
    w.z=6.35f;
    for(int i=0;i<5;i++) ow_world_step(&w,(struct ow_input){.forward=1,.right=1},.1f);
    ASSERT(w.x>5 && w.z>6.33f);
_test_next:
    return failures;
}

static int walking_replay(void)
{
    int failures = 0;
    struct ow_world a, b, changed;
    const float dt = 1.0f / 60.0f;
    ow_world_init(&a);
    ow_world_init(&b);
    ow_world_init(&changed);
    const float start_x = a.x, start_z = a.z;

    for (int tick = 1; tick <= 180; ++tick) {
        const struct ow_input input = {
            .forward = tick <= 60 ? 1.0f : 0.0f,
            .right = tick > 60 && tick <= 120 ? 1.0f : 0.0f,
            .orbit = tick == 90 ? 0.125f : 0.0f,
            .jump = tick == 121,
        };
        struct ow_input changed_input = input;
        if (tick == 1)
            changed_input.forward = 0.5f;

        ow_world_step(&a, input, dt);
        ow_world_step(&b, input, dt);
        ow_world_step(&changed, changed_input, dt);

        ASSERT(ow_world_digest(&a) == ow_world_digest(&b));
        ASSERT(a.x == b.x && a.y == b.y && a.z == b.z);
        ASSERT(a.vy == b.vy);
        ASSERT(a.in_house == b.in_house);
        if (tick == 1) {
            ASSERT(ow_world_digest(&a) != ow_world_digest(&changed));
            ASSERT(a.z < changed.z && changed.z < start_z);
        }
        if (tick == 120)
            ASSERT(a.x > start_x);
        if (tick == 121)
            ASSERT(a.y > 0.0f && a.vy > 0.0f);
    }
    ASSERT(a.orbit > 0.0f);
    ASSERT(a.y == 0.0f && a.vy == 0.0f);
_test_next:
    return failures;
}

static int invalid_formats(void)
{
    int failures=0;
    FILE *f=tmpfile();
    struct ow_video v;
    ASSERT(f);
    ASSERT(fputs("YUV4MPEG2 W1282 H720 F30:1\nYUV4MPEG2 W2 H3 F30:1\n"
                 "YUV4MPEG2 W2 H2 F30:0\nYUV4MPEG2 W2 H2 C420p10\n"
                 "YUV4MPEG2 W1280 H720 F30000:1001 C420mpeg2\n",f)>=0);
    rewind(f);
    for(int i=0;i<4;i++) ASSERT(!ow_video_header(f,&v));
    ASSERT(ow_video_header(f,&v) && v.num==30000 && v.den==1001);
_test_next:
    if(f) fclose(f);
    return failures;
}

static int decode_frames(void)
{
    int failures=0;
    FILE *f=tmpfile();
    const char data[]="YUV4MPEG2 W2 H2 F24:1 Ip C420jpeg\n"
        "FRAME\n\x10\xeb\xeb\x10\x80\x80" "FRAME\n\x51\x51\x51\x51\x5a\xf0";
    const uint8_t expected[]={0,0,0,255,255,255,255,255,255,255,255,255,0,0,0,255};
    uint8_t planes[6],out[16],rgb[3];
    struct ow_video v;
    ASSERT(f);
    ASSERT(fwrite(data,1,sizeof data-1,f)==sizeof data-1);
    rewind(f);
    ASSERT(ow_video_header(f,&v) && v.width==2 && v.height==2 && v.num==24 && v.den==1);
    ASSERT(ow_video_frame(f,v,planes,out,rgb));
    ASSERT(!memcmp(out,expected,sizeof out));
    ASSERT(rgb[0]==127 && rgb[1]==127 && rgb[2]==127);
    ASSERT(ow_video_frame(f,v,planes,out,rgb));
    ASSERT(rgb[0]==255 && rgb[1]==0 && rgb[2]==0);
    ASSERT(!ow_video_frame(f,v,planes,out,rgb));
_test_next:
    if(f) fclose(f);
    return failures;
}

static int gpu_runtime_cases(void)
{
    int failures = 0;
    struct ow_world a, b;
    ow_world_init(&a);
    ow_world_init(&b);
    ASSERT(ow_world_digest(&a) == ow_world_digest(&b));
    ow_world_step(&a, (struct ow_input){.forward = 1.0f}, 1.0f / 60.0f);
    ASSERT(ow_world_digest(&a) != ow_world_digest(&b));

    struct zgpu_adapter_info sw = sky_gpu_adapter_from_gl("Mesa", "llvmpipe (LLVM 18.1)");
    ASSERT(sw.device_type == ZGPU_DEVICE_CPU && sw.vram_bytes == 0);

    struct zgpu_adapter_info hw_gl = sky_gpu_adapter_from_gl("NVIDIA Corporation", "NVIDIA GeForce RTX 2080 SUPER");
    ASSERT(hw_gl.device_type == ZGPU_DEVICE_DISCRETE && hw_gl.vendor_id == 0x10DEu);

    struct zgpu_adapter_info vk_cands[2] = {
        {
            .vendor_id = 0x8086u, .device_id = 0x1234u,
            .device_type = ZGPU_DEVICE_INTEGRATED,
            .device_name = "Intel Iris",
            .vram_bytes = UINT64_C(1) << 30, .max_workgroup_x = 512,
            .supports_compute = true, .evidence = ZGPU_EVIDENCE_ENUMERATED
        },
        {
            .vendor_id = 0x10DEu, .device_id = 0x1E81u,
            .device_type = ZGPU_DEVICE_DISCRETE,
            .device_name = "NVIDIA GeForce RTX 2080 SUPER",
            .vram_bytes = UINT64_C(8) << 30, .max_workgroup_x = 1024,
            .supports_compute = true, .evidence = ZGPU_EVIDENCE_ENUMERATED
        }
    };
    struct sky_gpu_runtime rt;
    ASSERT(sky_gpu_runtime_init_with_adapters(&rt, vk_cands, 2, "Mesa", "llvmpipe", 16667u));
    ASSERT(rt.backend == SKY_GPU_BACKEND_VULKAN);
    ASSERT(rt.selected_vulkan_index == 1u);
    ASSERT(rt.hardware_qualified);
    ASSERT(rt.governor.tier == SKY_QUALITY_ULTRA);

    char json[512];
    ASSERT(sky_gpu_runtime_report_json(&rt, json, sizeof(json)));
    ASSERT(strstr(json, "RTX 2080 SUPER") != NULL);
    ASSERT(strstr(json, "\"quality_tier\":\"ULTRA\"") != NULL);

    /* Slow frames step quality down; sustained fast frames recover upward. */
    enum sky_gpu_quality_tier tier = rt.governor.tier;
    for (int i = 0; i < 4; ++i)
        tier = sky_gpu_runtime_record_frame(&rt, 30000u);
    ASSERT(tier == SKY_QUALITY_HIGH);
    for (int i = 0; i < 16; ++i)
        tier = sky_gpu_runtime_record_frame(&rt, 8000u);
    ASSERT(tier == SKY_QUALITY_ULTRA);

    /* Fallback to GL hardware when Vulkan has no hardware adapters. */
    ASSERT(sky_gpu_runtime_init_with_adapters(&rt, NULL, 0, "NVIDIA Corporation", "RTX 2080 SUPER", 16667u));
    ASSERT(rt.backend == SKY_GPU_BACKEND_OPENGL && rt.hardware_qualified);

    /* Fallback to CPU reference when only software renderers are present. */
    ASSERT(sky_gpu_runtime_init_with_adapters(&rt, NULL, 0, "Mesa", "llvmpipe", 16667u));
    ASSERT(rt.backend == SKY_GPU_BACKEND_CPU && !rt.hardware_qualified);
    ASSERT(rt.governor.tier == SKY_QUALITY_MEDIUM);

    /* Boundary & invalid-input checks. */
    ASSERT(ow_world_digest(NULL) == 0);
    ASSERT(!sky_gpu_runtime_init_with_adapters(NULL, NULL, 0, NULL, NULL, 16667u));
    ASSERT(!sky_gpu_runtime_report_json(NULL, json, sizeof(json)));
    ASSERT(!sky_gpu_runtime_report_json(&rt, json, 16u));

    /* Live zgpu_port probe executes safely regardless of host GPU presence. */
    ASSERT(sky_gpu_runtime_init(&rt, NULL, NULL, 16667u, false));
    ASSERT(rt.initialized);
_test_next:
    return failures;
}

int test_openworld_tv(void);
int test_openworld_tv(void)
{
    return walk()+viewing()+movement()+walking_replay()+decode_frames()+invalid_formats()+gpu_runtime_cases();
}
