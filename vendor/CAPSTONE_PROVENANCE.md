# Capstone Disassembly Framework — bundled third-party component

- Project: <https://github.com/capstone-engine/capstone>
- Distribution: <https://pypi.org/project/capstone/5.0.9/>
- Package file: `capstone-5.0.9-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl`
- SHA-256: `273fd8d747d2e35c88f91450be51a603ecfaafb00d96d9f315dcb8689c86193e`
- Contents used: `capstone/*.py` and `capstone/lib/libcapstone.so` from the unmodified official wheel.
- License: BSD-style redistribution license, see `capstone-5.0.9.dist-info/LICENSE.TXT` (included verbatim).
- Scope: Linux glibc x86-64 (Steam Deck); no installer or network access needed on the device.

Note: the Python binding included in the 5.0.9 release wheel still reports the internal `__version__` value `5.0.7`; the pinned wheel distribution's published version is 5.0.9.
