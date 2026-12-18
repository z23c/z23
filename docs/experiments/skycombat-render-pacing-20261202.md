<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Sky Combat interactive render pacing

On 2026-12-02, source `53593be4468ae371c33d4308e50fc5ad62a4fe94` was
built with Clang 23.1.6 on an AMD Ryzen 9 7950X3D. The opt-in
`--render-fps=120` requests a 120 Hz presentation limit and advances the
simulation in bounded 60 Hz ticks. Presentation depends on the renderer and
is not a display refresh-rate guarantee.

`make t-fast-exact ONLY=skycombat_qa_frames` passed with no skips. Its normal
entry fixture observed eight presentations, four ticks, four render-only
frames, and one gun and boost action from inputs released before the first
tick. A held-input catch-up case observed 48 ticks and 48 gun updates; invalid
rates and combinations with QA were refused before window creation. The real
game binary also refused duplicate, agent, and QA combinations with exit 2.

The real game ran with Xvfb and an OpenGL renderer. A debugger observed 180
presentations, 878 ticks, 855 local aircraft updates and 24 shots after
injected start, movement and fire input. A second run resized the window to
320 by 180 and used one presentation breakpoint: 180 presentations, 211
ticks and 10 render-only frames. Debugger and software-renderer overhead
prevent these runs from establishing sustained 120 Hz presentation or
physical display scanout.
