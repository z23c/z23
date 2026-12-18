# zdoor

Caller-owned physical door registry. One open fraction drives hinged, sliding,
automatic and double-hinged leaves. That fraction is projected together into
collision passage, portal visibility, acoustic occlusion, navigation
passability, lighting transmittance and a versioned persistence record.

No function allocates. The caller owns the registry and any bound portal graph,
navigation mesh and persistence slot. Door i claims navigation tiles (0, i)
and (1, i). A locked leaf rejects an open command until the matching key is
presented. A body standing in the doorway stops the leaf from closing.
