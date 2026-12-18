# zsceneimport

An incremental planner for scene cooking. Register raw inputs and processing
inputs separately, then connect products to their source, processing, and
runtime dependencies. A processing input can represent a tool version,
target profile, or quality setting. Stable numeric IDs identify assets and
their roles in recipes.

Call `zsi_recompute_dirty` to plan a build and `zsi_step_background` at each
frame boundary with a cook-job budget. A dependent enters the ready queue
only after its runtime inputs settle. If the cooked bytes of an input are
unchanged, the dependent can reuse its last successful product. The manifest
hash covers product IDs, kinds, content digests, and byte lengths in ID order.

The application supplies the cook callback and owns its artifact storage.
With an optional live manager, the planner stages changed artifacts and direct runtime bindings in a
single transaction after all jobs succeed. The live manager resolves runtime
references against the proposed bundle and retains prior revisions under its
normal lifetime rules. A rejected publication preserves the previous scene and
the completed work can be retried. A cook failure requires a fresh plan.

A no-op build leaves live rollbacks in place. A subsequent publication checks
its runtime references against the live revisions and fails if a required
artifact is unavailable in the proposed bundle.
