<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Best 20 Game Development Packages

Pick a package by the job you need done. Each package link opens its runnable API example. The last column names another in-tree consumer where one exists.

| Area | Package | Use it for | Integrated consumer |
|---|---|---|---|
| Math | [zmath](../../contexts/commons/packages/zmath/app/main.c) | Checked integer math for dimensions and buffer sizes | |
| Physics / collision | [zphysics](../../contexts/commons/packages/zphysics/app/main.c) | Rigid bodies, contacts, and restitution | [World simulation](../../contexts/commons/packages/zworldsim/zcode-package.json) |
| Physics / collision | [zcollision](../../contexts/commons/packages/zcollision/app/main.c) | Primitive overlap, convex collision, and contact queries | [Wheel contact](../../contexts/commons/packages/zwheelcontact/src/zwc_query.c) |
| Physics / collision | [zcloth](../../contexts/commons/packages/zcloth/app/main.c) | XPBD cloth with wind, self-contact, and tearing | |
| Rendering / geometry | [zobjmesh](../../contexts/commons/packages/zobjmesh/app/main.c) | Import OBJ and MTL with welded vertices and tangent frames | |
| Rendering / geometry | [zmesh](../../contexts/commons/packages/zmesh/app/main.c) | Generate indexed primitive meshes | [Render qualification](../../contexts/commons/packages/zrenderqual/src/zrenderqual.c) |
| Rendering / geometry | [zrender](../../contexts/commons/packages/zrender/app/main.c) | Transform and draw triangles into a caller-owned framebuffer | [Render qualification](../../contexts/commons/packages/zrenderqual/src/zrenderqual.c) |
| Materials | [zmaterial](../../contexts/commons/packages/zmaterial/app/main.c) | Metallic-roughness presets, BRDFs, and procedural textures | [Trace qualification](../../contexts/commons/packages/ztracequal/src/ztracequal.c) |
| Animation / character | [zanim](../../contexts/commons/packages/zanim/app/main.c) | Sample skeletal poses and skin vertices | [Pose warp](../../contexts/commons/packages/zposewarp/include/zposewarp/zposewarp.h) |
| Animation / character | [zcharacter](../../contexts/commons/packages/zcharacter/app/main.c) | Move a kinematic capsule through obstacles | [NPC qualification](../../contexts/commons/packages/znpcqual/src/znpcqual.c) |
| Audio | [zaudio](../../contexts/commons/packages/zaudio/app/main.c) | Mix voices and loop or resample clips | [World simulation](../../contexts/commons/packages/zworldsim/zcode-package.json) |
| World / terrain | [zterrain](../../contexts/commons/packages/zterrain/app/main.c) | Generate, erode, and raycast heightfields | [Biome streaming](../../contexts/commons/packages/zbiomestream/include/zbiomestream/zbiomestream.h) |
| World / weather | [zweather](../../contexts/commons/packages/zweather/app/main.c) | Simulate sky, wind, and ground conditions | [Weather lighting](../../contexts/commons/packages/zweatherlight/zcode-package.json) |
| Input / camera / HUD | [zinput](../../contexts/commons/packages/zinput/app/main.c) | Map controller and keyboard events to actions | |
| Input / camera / HUD | [zcamera](../../contexts/commons/packages/zcamera/app/main.c) | Orbit, follow and frame a target | [Drive qualification](../../contexts/commons/packages/zdrivequal/src/zdrivequal.c) |
| Input / camera / HUD | [zhud](../../contexts/commons/packages/zhud/app/main.c) | Lay out overlays, speech bubbles, and radar | |
| Networking | [zsession](../../contexts/commons/packages/zsession/app/main.c) | Manage lobbies and session membership | |
| Networking | [zreplicate](../../contexts/commons/packages/zreplicate/app/main.c) | Encode entity state and snapshot deltas | |
| Replay | [zreplay](../../contexts/commons/packages/zreplay/app/main.c) | Record and replay fixed-tick input | |
| Testing | [zplaytest](../../contexts/commons/packages/zplaytest/app/main.c) | Script input and assert game state | [Sky Combat QA](../../apps/skycombat/include/sky_combat/qa_timing.h) |

Run from the repository root with a C23 compiler. Each example builds and runs in a disposable directory (all 20 pass with zero warnings under `-std=c23 -O2 -Wall -Wextra` on verified Linux and Windows UCRT64 hosts; see [verification evidence and benchmarks](GAME_TRUST_AND_EVIDENCE.md)). To export these 20 packages plus starter examples as a standalone SDK outside this checkout, run `make export-game-sdk`.

```sh
(
    set -eu
    packages=$PWD/contexts/commons/packages
    scratch=$(mktemp -d /tmp/z23-game-demos.XXXXXX)
    trap 'rm -f "$scratch/demo" "$scratch/demo.exe"; rmdir "$scratch"' EXIT
    cd "$scratch"
    for name in zmath zphysics zcollision zcloth zobjmesh zmesh zrender zmaterial \
        zanim zcharacter zaudio zterrain zweather zinput zcamera zhud \
        zsession zreplicate zreplay zplaytest; do
        p=$packages/$name
        printf '\n--- %s ---\n' "$name"
        cc -std=c23 -I"$p/include" "$p/app/main.c" "$p"/src/*.c -lm -o demo
        case $name in
            zmath) ./demo mul 1920 1080 ;;
            zrender|zmaterial|zaudio|zsession|zplaytest) ./demo selftest ;;
            *) ./demo ;;
        esac
    done
)
```

## Duplicate Audit & Consolidation

- **Bowling.** Start with [zbowling](../../contexts/commons/packages/zbowling/README.md) for a complete game, with fixed-step 3D pin dynamics, ball design, and ten-frame scoring. Keep [zbowl](../../contexts/commons/packages/zbowl/README.md) for externally forced motion and implicit-midpoint free rotation, [zbowldyn](../../contexts/commons/packages/zbowldyn/README.md) for reverse oil and explicit flare-ring sampling, and [zbowllane](../../contexts/commons/packages/zbowllane/README.md) for whole-shot trajectory samples and entry-angle data. Ball construction and oil transfer remain overlapping areas.
- **Cloth.** Start with [zcloth](../../contexts/commons/packages/zcloth/README.md) for caller-sized XPBD, spatial-hash self-contact, tearing, and tetrahedra. Keep [zclothfem](../../contexts/commons/packages/zclothfem/README.md) for projected implicit anisotropic FEM and [zclothsim](../../contexts/commons/packages/zclothsim/README.md) for signed dihedral folds and transactional steps. XPBD distance and particle-contact code still overlaps.
- **OBJ.** Start with [zobjmesh](../../contexts/commons/packages/zobjmesh/README.md) for relative indices, welded geometry, MTL, and tangent frames. Retired `zobjload` after carrying over RGB and forward references. The migration notes show how to recover triangle-soup output and explain the welding cost.
- **Reference and duplicate scan.** Repository-wide tracked source, manifests, tests, docs, and corpus had no references to these nine packages outside their own directories before this change. A sweep of 1,208 Commons implementation files found no exact copies. Closest additional overlaps were [BC texture codecs](../../contexts/commons/packages/zbcdec/README.md) and [BC codecs with signed BC4](../../contexts/commons/packages/zbcdecode/README.md), and [zmipgen](../../contexts/commons/packages/zmipgen/README.md) and [zmips](../../contexts/commons/packages/zmips/README.md), which differ in color quantization and layout.

<!-- claim: file-present contexts/commons/packages/zmath/app/main.c # checked math example -->
<!-- claim: file-present contexts/commons/packages/zphysics/app/main.c # rigid body example -->
<!-- claim: file-present contexts/commons/packages/zcollision/app/main.c # collision example -->
<!-- claim: file-present contexts/commons/packages/zcloth/app/main.c # cloth example -->
<!-- claim: file-present contexts/commons/packages/zobjmesh/app/main.c # OBJ example -->
<!-- claim: file-present contexts/commons/packages/zmesh/app/main.c # geometry example -->
<!-- claim: file-present contexts/commons/packages/zrender/app/main.c # rasterization example -->
<!-- claim: file-present contexts/commons/packages/zmaterial/app/main.c # material example -->
<!-- claim: file-present contexts/commons/packages/zanim/app/main.c # animation example -->
<!-- claim: file-present contexts/commons/packages/zcharacter/app/main.c # controller example -->
<!-- claim: file-present contexts/commons/packages/zaudio/app/main.c # mixer example -->
<!-- claim: file-present contexts/commons/packages/zterrain/app/main.c # terrain example -->
<!-- claim: file-present contexts/commons/packages/zweather/app/main.c # weather example -->
<!-- claim: file-present contexts/commons/packages/zinput/app/main.c # input example -->
<!-- claim: file-present contexts/commons/packages/zcamera/app/main.c # camera example -->
<!-- claim: file-present contexts/commons/packages/zhud/app/main.c # HUD example -->
<!-- claim: file-present contexts/commons/packages/zsession/app/main.c # session example -->
<!-- claim: file-present contexts/commons/packages/zreplicate/app/main.c # replication example -->
<!-- claim: file-present contexts/commons/packages/zreplay/app/main.c # replay example -->
<!-- claim: file-present contexts/commons/packages/zplaytest/app/main.c # testing example -->
