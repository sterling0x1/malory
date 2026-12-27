# Vendored Keystone Engine 0.9.2

Source: the official Keystone Engine authors and project:

- https://github.com/keystone-engine/keystone
- https://pypi.org/project/keystone-engine/0.9.2/

Vendored distribution: `keystone_engine-0.9.2-py2.py3-none-manylinux1_x86_64.whl`

Official wheel SHA256: `5a5316a34323620b1bba31dcfe9e4b4ca6f0c030e82fc7a151da7c8fbe81a379`

Source distribution: `keystone-engine-0.9.2.tar.gz`

Official source archive SHA256: `2f7af62dab0ce6c2732dbb4f31cfa2184a8a149e280b96b92ebc0db84c6e50f5`

Installed Python bindings and bundled native core live in `vendor/keystone/`.
The full matching upstream source archive is included in
`vendor/keystone_engine-0.9.2.dist-info/keystone-engine-0.9.2.tar.gz` for
rebuilding the native Keystone shared library.

The upstream BSD Python-binding notice (`LICENSE.TXT`), native GPL core
(`COPYING`), and upstream FOSS exception (`EXCEPTIONS-CLIENT`) are included in
`vendor/keystone_engine-0.9.2.dist-info/`. No native library modifications
were made for Reroll+.

Keystone is imported under the private `_rerollplus_bundled_keystone` module
alias to avoid interference with other Decky plugins that use their own copy.
