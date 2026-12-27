# Malory v0.9.6 no-Unity scope

The user explicitly chose to remove optional Unity support. All other prior
runtime backend implementation source is retained without modification.
This source prerelease omits compiled artifacts; see SOURCE-PRERELEASE.md.
The original v0.9.6 private package is preserved separately.

Removed: Unity UI, RPC, worker/companion, Unity-only tests, BepInEx loader,
managed-assembly dependencies, related source-reference archives and notices.
No affected-game files are automatically uninstalled or touched by this
change. The private no-Unity build is not a native-console or PS5 release.

Generated fixture binaries/save are omitted; their generators and verified
checksums remain. The duplicate Eden source archive contained a redundant
compiled artifact and private logs; the complete direct corresponding source,
build recipe and relevant tests remain. UI upstream source snapshots and
attributions remain. Historical workspace-specific lab tools not part of the
shipping plugin are excluded as listed below. They are retained in the prior
private owner archive.

Omitted optional local lab scripts:

- `tools/cemu_lab/mkelf.py`
- `tools/ps2_lab/code.py`
- `tools/ps2_lab/mkelf.py`
- `tools/ps2_lab/run.sh`
- `tools/retroarch_lab/dbg_test.py`
- `tools/retroarch_lab/dc_regs.py`
- `tools/retroarch_lab/n64_cheat.py`
- `tools/retroarch_lab/n64_dyn.py`
- `tools/retroarch_lab/n64_jit_test.py`
- `tools/retroarch_lab/n64_stub.py`
- `tools/retroarch_lab/n64rom.py`
- `tools/retroarch_lab/ps1_hit.py`
- `tools/retroarch_lab/ps1rom.py`
- `tools/retroarch_lab/psp_find.py`
- `tools/retroarch_lab/psp_probe.py`
- `tools/retroarch_lab/psp_regs.py`
- `tools/retroarch_lab/pspelf.py`
- `tools/retroarch_lab/quit_test.py`
- `tools/retroarch_lab/sat_hit.py`
- `tools/retroarch_lab/sat_widths.py`
- `tools/retroarch_lab/test_adapter.py`
